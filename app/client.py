"""设备端：首次登记的 Happy-Eyeballs 式双栈竞速。

规则（与需求一一对应）：
1. 先拨 IPv6；
2. 250ms 内 IPv6 未通过 TLS 身份校验 -> 并行发起 IPv4 拨号；
3. IPv6 提前失败 -> 立即拨 IPv4；
4. 自首次拨号起至多等 2s，只用首条通过校验的连接发一次登记 POST，
   取消其余尝试并关闭未选中的连接；
5. 两路都未通过校验 -> 不发送登记；
6. 发送后、收到完整回执前断线，或开始发送起 2s 仍无完整回执
   -> 结果未知，绝不换路重发。

TLS 的 SNI 与证书校验均使用**所请求的服务名**；登记请求的 HTTP Host
也必须与该服务名一致。路由表中标记为不可用的地址族不会拨号。

拨号使用真实 IPv4（AF_INET）/ IPv6（AF_INET6）套接字。
"""
from __future__ import annotations

import json
import queue
import socket
import ssl
import threading
import time
import uuid

STAGGER_S = 0.250        # IPv6 -> IPv4 交错时延
VERIFY_WINDOW_S = 2.0    # 自首次拨号起，等待任一路通过 TLS 校验的最长时间
RECEIPT_TIMEOUT_S = 2.0  # 自开始发送起，等待完整回执的最长时间


class Attempt:
    """一路拨号尝试的状态与结果。"""

    def __init__(self, family: str):
        self.family = family  # 'ipv6' | 'ipv4'
        self.started = False
        self.start_ms: float | None = None  # 相对首次拨号的起始毫秒数
        self.dial = "not_attempted"
        self.handshake = "not_attempted"
        self.cancelled = False
        self.sock: socket.socket | None = None
        self.tls: ssl.SSLSocket | None = None


def _close(sock) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass


def _cert_matches_service(tls: ssl.SSLSocket, service_name: str) -> bool:
    """显式核对证书 SAN；check_hostname 已强制校验，这里再取一次便于报错。"""
    try:
        cert = tls.getpeercert()
    except Exception:
        return False
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS" and value.rstrip(".").lower() == \
                service_name.rstrip(".").lower():
            return True
    return False


def _attempt(attempt: Attempt, addr: str, port: int, ctx: ssl.SSLContext,
             service_name: str, deadline: float,
             events: "queue.Queue") -> None:
    """单路尝试：TCP 拨号 -> TLS 握手（含证书与主机名校验）。

    SNI = 所请求的服务名；结果写回 attempt；最终结局投递到 events。
    """
    family_const = (socket.AF_INET6 if attempt.family == "ipv6"
                    else socket.AF_INET)
    sock = None
    try:
        sock = socket.socket(family_const, socket.SOCK_STREAM)  # 真实套接字
        attempt.sock = sock
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        sock.connect((addr, port))
    except Exception as exc:
        attempt.dial = ("cancelled" if attempt.cancelled
                        else f"fail: {type(exc).__name__}: {exc}")
        events.put(("fail", attempt.family))
        _close(sock)
        return
    attempt.dial = "ok"
    # 注意：wrap_socket 会 detach 原始套接字的 fd，之后关闭原始套接字
    # 无法中断握手。因此先包装（不立即握手），把 SSLSocket 交给编排器，
    # 再显式 do_handshake() —— 取消时关闭 SSLSocket 才能中断握手。
    try:
        tls = ctx.wrap_socket(sock, server_hostname=service_name,
                              do_handshake_on_connect=False)
        attempt.tls = tls
        tls.settimeout(max(0.05, deadline - time.monotonic()))
        tls.do_handshake()
        if not _cert_matches_service(tls, service_name):
            raise ssl.SSLCertVerificationError(
                f"certificate does not match requested service "
                f"{service_name!r}")
    except Exception as exc:
        attempt.handshake = ("cancelled" if attempt.cancelled
                             else f"fail: {type(exc).__name__}: {exc}")
        events.put(("fail", attempt.family))
        _close(attempt.tls)
        return
    attempt.handshake = "ok"
    events.put(("ok", attempt.family, tls))


def _http_response_complete(buf: bytes):
    """判断响应是否收齐（头 + Content-Length 指定的全部字节）。"""
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep:
        return False, None
    status = None
    lines = head.split(b"\r\n")
    try:
        status = int(lines[0].split()[1])
    except Exception:
        pass
    content_length = 0
    for line in lines[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = 0
    return len(body) >= content_length, status, body


def _send_registration_once(tls: ssl.SSLSocket, device_id: str,
                            service_name: str, run_id: str,
                            host_header: str | None = None):
    """在胜出的连接上发一次登记 POST 并等待完整回执。绝不换路重发。

    host_header 仅用于故障注入（故意与 SNI 不一致）；正常取服务名。
    返回 (registration, detail, receipt)。
    """
    body = json.dumps({"device_id": device_id, "run_id": run_id}).encode()
    request = (
        "POST /register HTTP/1.1\r\n"
        f"Host: {host_header or service_name}\r\n"   # 必须与 SNI 一致
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode() + body

    send_start = time.monotonic()
    try:
        tls.settimeout(RECEIPT_TIMEOUT_S)
        tls.sendall(request)
    except Exception as exc:
        return ("unknown",
                f"结果未知：发送登记请求失败（{type(exc).__name__}: {exc}）",
                None)

    buf = b""
    while True:
        remaining = RECEIPT_TIMEOUT_S - (time.monotonic() - send_start)
        if remaining <= 0:
            return "unknown", "结果未知：开始发送后 2 秒内未收到完整回执", None
        tls.settimeout(remaining)
        try:
            chunk = tls.recv(65536)
        except Exception as exc:
            return ("unknown",
                    f"结果未知：收到完整回执前连接中断"
                    f"（{type(exc).__name__}: {exc}）", None)
        if not chunk:
            return "unknown", "结果未知：收到完整回执前连接被对端关闭", None
        buf += chunk
        complete, status, resp_body = _http_response_complete(buf)
        if complete:
            elapsed_ms = (time.monotonic() - send_start) * 1000
            try:
                receipt = json.loads(resp_body.decode() or "{}")
            except Exception:
                receipt = {}
            if status is not None and 400 <= status < 500:
                return ("rejected",
                        f"样例端拒绝本次登记（HTTP {status}），"
                        "该请求未计入实收次数", receipt)
            if status != 200:
                return ("unknown",
                        f"回执 HTTP {status}，无法确认登记结果", receipt)
            return ("success",
                    f"收到完整回执 HTTP {status}，耗时 {elapsed_ms:.1f}ms",
                    receipt)


def run_device_registration(device_id: str, ctx: ssl.SSLContext,
                            service_name: str, targets: dict,
                            available_families,
                            host_header_override: str | None = None) -> dict:
    """执行一次完整的首次登记演练。

    service_name: 本次选择的服务名（SNI 与 Host 均使用它）
    targets: {'ipv6': (addr, port), 'ipv4': (addr, port)}
    available_families: 路由表中该服务名可用的地址族集合
    host_header_override: 仅故障注入用（故意让 Host 与 SNI 不一致）
    返回报告 dict（不含样例端实收次数，由调用方补充）。
    """
    run_id = uuid.uuid4().hex[:12]
    available = {f for f in ("ipv6", "ipv4") if f in available_families}
    t0 = time.monotonic()
    deadline = t0 + VERIFY_WINDOW_S
    events: queue.Queue = queue.Queue()
    attempts = {"ipv6": Attempt("ipv6"), "ipv4": Attempt("ipv4")}
    threads: list[threading.Thread] = []

    def start(family: str) -> None:
        a = attempts[family]
        a.started = True
        a.start_ms = round((time.monotonic() - t0) * 1000, 1)
        addr, port = targets[family]
        t = threading.Thread(
            target=_attempt,
            args=(a, addr, port, ctx, service_name, deadline, events),
            daemon=True, name=f"dial-{family}")
        t.start()
        threads.append(t)

    v4_started = False

    def ensure_v4() -> None:
        nonlocal v4_started
        if not v4_started and "ipv4" in available:
            v4_started = True
            start("ipv4")

    failed: set[str] = set()
    winner: str | None = None
    winner_tls: ssl.SSLSocket | None = None

    def consume(ev) -> bool:
        """处理一个尝试结局；返回 True 表示已分出胜负。"""
        nonlocal winner, winner_tls
        if ev[0] == "ok":
            winner, winner_tls = ev[1], ev[2]
            return True
        failed.add(ev[1])
        return False

    if "ipv6" in available:
        # 规则 1：先拨 IPv6
        start("ipv6")
        if "ipv4" in available:
            # 规则 2/3：250ms 交错 —— 未过校验则并行拨 IPv4；提前失败立即拨
            stagger_end = t0 + STAGGER_S
            while winner is None and not v4_started:
                remaining = stagger_end - time.monotonic()
                if remaining <= 0:
                    ensure_v4()
                    break
                try:
                    ev = events.get(timeout=remaining)
                except queue.Empty:
                    ensure_v4()  # 250ms 内未通过 TLS 校验 -> 并行拨 IPv4
                    break
                if consume(ev):
                    break
                ensure_v4()  # IPv6 提前失败 -> 立即拨 IPv4
        # IPv4 不可用时只等 IPv6 结局（下方统一等待）
    else:
        # 仅 IPv4 可用：直接拨 IPv4
        ensure_v4()

    # 规则 4：自首次拨号起至多等 2s，首条通过校验的连接胜出
    while winner is None and len(failed) < len(available):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            ev = events.get(timeout=remaining)
        except queue.Empty:
            break
        consume(ev)

    # 取消其余尝试、关闭未选中的连接
    for fam, a in attempts.items():
        if fam == winner:
            continue
        a.cancelled = True
        _close(a.tls)   # 握手进行中时 SSLSocket 已存在，关它才能中断
        _close(a.sock)
    for t in threads:
        t.join(timeout=1.0)
    # 收掉迟到事件，关闭漏网连接
    while True:
        try:
            ev = events.get_nowait()
        except queue.Empty:
            break
        if ev[0] == "ok" and ev[1] != winner:
            _close(ev[2])
    # 兜底：join 期间仍有败北线程完成握手的，一并关闭
    for fam, a in attempts.items():
        if fam != winner and a.tls is not None:
            _close(a.tls)

    # 规则 5/6：两路都未通过则不发；发出后断线或超时则结果未知
    receipt = None
    if not available:
        registration = "not_sent"
        detail = "所选服务名在路由表中没有可用地址族，未拨号、未发送登记"
    elif winner is None or winner_tls is None:
        registration = "not_sent"
        detail = "可用地址族均未在 2 秒内通过 TLS 身份校验，未发送登记"
    else:
        registration, detail, receipt = _send_registration_once(
            winner_tls, device_id, service_name, run_id,
            host_header=host_header_override)
        # 设备端再次核对：服务端声明的实际服务必须就是所请求的服务名。
        served = (receipt or {}).get("service")
        if (registration == "success" and served is not None
                and served != service_name):
            registration = "unknown"
            detail = (f"回执中的实际服务 {served!r} 与所请求的服务名 "
                      f"{service_name!r} 不一致，结果未知")

    attempts_report = []
    for fam in ("ipv6", "ipv4"):
        a = attempts[fam]
        attempts_report.append({
            "family": fam,
            "available": fam in available,
            "started": a.started,
            "start_ms": a.start_ms,
            "dial": a.dial,
            "handshake": a.handshake,
            "selected": fam == winner,
        })

    return {
        "run_id": run_id,
        "device_id": device_id,
        "service_name": service_name,
        "available_families": sorted(available),
        "constants": {
            "stagger_ms": int(STAGGER_S * 1000),
            "verify_window_ms": int(VERIFY_WINDOW_S * 1000),
            "receipt_timeout_ms": int(RECEIPT_TIMEOUT_S * 1000),
        },
        "attempts": attempts_report,
        "winner_family": winner,
        "registration": registration,
        "registration_detail": detail,
        # 服务端回执中的路由版本（握手开始时固定的快照）与实际服务
        "route_version": (receipt or {}).get("route_version"),
        "route_generation": (receipt or {}).get("route_generation"),
        "served_service": (receipt or {}).get("service"),
        "receipt": receipt,
    }
