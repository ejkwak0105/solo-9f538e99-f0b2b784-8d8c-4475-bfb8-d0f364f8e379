"""样例云端：在真实 IPv4 / IPv6 套接字上提供 TLS 登记服务。

两路监听相互独立，每路可按当次演练配置：
- handshake_delay_ms       TLS 握手延时（接受 TCP 后、开始握手前睡眠）
- cert_mismatch            改用名称不符的证书（同一 CA 签发）
- disconnect_after_receipt 收齐登记请求后断开连接，不回执

每收齐一份登记请求，按 run_id 计数，供演练接口核对「实收次数」。
"""
from __future__ import annotations

import json
import socket
import ssl
import threading
import time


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


def _default_family_cfg() -> dict:
    return {
        "handshake_delay_ms": 0,
        "cert_mismatch": False,
        "disconnect_after_receipt": False,
    }


def _read_http_message(sock):
    """读一个完整的 HTTP 报文（请求行/状态行 + 头 + Content-Length 体）。

    返回 (head_bytes, body_bytes)；连接提前关闭或报文不完整时返回 None。
    """
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        data += chunk
        if len(data) > 1_000_000:
            return None
    head, _, body = data.partition(b"\r\n\r\n")
    content_length = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = 0
    while len(body) < content_length:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        body += chunk
    return head, body[:content_length]


class SampleCloud:
    def __init__(self, port: int, good_cert: str, good_key: str,
                 bad_cert: str, bad_key: str):
        self.port = port
        self._good_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._good_ctx.load_cert_chain(good_cert, good_key)
        self._bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._bad_ctx.load_cert_chain(bad_cert, bad_key)

        self._scenario_lock = threading.Lock()
        self._scenario = {
            "ipv4": _default_family_cfg(),
            "ipv6": _default_family_cfg(),
        }

        self._counts_lock = threading.Lock()
        self._counts: dict[str, dict[str, int]] = {}

        self.listeners: list[dict] = []

    # ---- 当次演练配置与实收统计 -------------------------------------

    def set_scenario(self, scenario: dict) -> None:
        with self._scenario_lock:
            for fam in ("ipv4", "ipv6"):
                if fam in scenario:
                    self._scenario[fam].update(scenario[fam])

    def received_by_family(self, run_id: str) -> dict:
        with self._counts_lock:
            return dict(self._counts.get(run_id, {"ipv4": 0, "ipv6": 0}))

    # ---- 监听 --------------------------------------------------------

    def start(self, bind_v6: str = "::", bind_v4: str = "0.0.0.0") -> None:
        self._listen(socket.AF_INET6, bind_v6, "ipv6")
        self._listen(socket.AF_INET, bind_v4, "ipv4")

    def _listen(self, family_const, addr: str, label: str) -> None:
        try:
            s = socket.socket(family_const, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family_const == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, self.port))
            s.listen(64)
        except Exception as exc:  # 例如容器未启用 IPv6
            print(f"[sample-cloud] {label} listen on [{addr}]:{self.port} "
                  f"failed: {exc}", flush=True)
            return
        self.listeners.append({"family": label, "addr": addr, "port": self.port})
        threading.Thread(target=self._accept_loop, args=(s, label),
                         daemon=True, name=f"accept-{label}").start()
        print(f"[sample-cloud] {label} listening on [{addr}]:{self.port}",
              flush=True)

    def _accept_loop(self, lsock: socket.socket, family: str) -> None:
        while True:
            try:
                conn, _peer = lsock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, family),
                             daemon=True, name=f"conn-{family}").start()

    # ---- 单连接处理 ---------------------------------------------------

    def _handle(self, conn: socket.socket, family: str) -> None:
        conn.settimeout(30)
        with self._scenario_lock:
            cfg = dict(self._scenario[family])
        try:
            delay = cfg.get("handshake_delay_ms", 0) / 1000
            if delay > 0:
                time.sleep(delay)  # 模拟 TLS 握手延时
            ctx = self._bad_ctx if cfg.get("cert_mismatch") else self._good_ctx
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
            except Exception:
                _close(conn)  # 对端可能已取消本次尝试
                return
            with tls:
                msg = _read_http_message(tls)
                if msg is None:
                    return
                _head, body = msg
                try:
                    payload = json.loads(body.decode() or "{}")
                except Exception:
                    payload = {}
                run_id = str(payload.get("run_id", ""))
                if run_id:
                    with self._counts_lock:
                        c = self._counts.setdefault(
                            run_id, {"ipv4": 0, "ipv6": 0})
                        c[family] += 1
                if cfg.get("disconnect_after_receipt"):
                    return  # 收齐登记后直接断开，不发回执
                resp_body = json.dumps({
                    "status": "registered",
                    "run_id": run_id,
                    "device_id": payload.get("device_id"),
                    "via": family,
                }).encode()
                tls.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(resp_body)}\r\n".encode()
                    + b"Connection: close\r\n\r\n"
                    + resp_body
                )
        except Exception:
            pass
        finally:
            _close(conn)
