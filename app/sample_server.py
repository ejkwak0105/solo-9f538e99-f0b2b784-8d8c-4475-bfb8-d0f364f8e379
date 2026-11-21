"""样例云端：同一双栈监听上按 TLS SNI 选择证书和登记处理器。

要点：
- 双栈监听（IPv4 与 IPv6 同端口）。连接地址族由对端地址判定。
- 每个连接在**开始处理（即握手开始）时**固定一份路由快照；之后即使
  发布了新路由，本连接仍按旧快照选择证书、判定可用性并登记。
- TLS 握手时按 SNI 选择该服务名的证书；SNI 未发布、SNI 缺失或该地址族
  在快照中不可用 -> 握手失败。
- 登记请求必须 HTTP Host 与 SNI 一致，且 Host 即所选服务；不一致的
  请求直接拒绝，且**不计入**实收次数。
- 每份被接受的登记按 run_id 计数，并按地址族拆分，供演练接口核对。
"""
from __future__ import annotations

import json
import socket
import ssl
import threading
import time

from .certs import CertificateAuthority
from .routes import RouteTable, normalize_service_name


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


def _read_http_message(sock):
    """读一个完整 HTTP 报文；连接提前关闭或报文不完整返回 None。"""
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


def _parse_http_head(head: bytes) -> tuple[str, str, dict[str, str]]:
    lines = head.split(b"\r\n")
    try:
        method, target, _version = lines[0].decode("latin-1").split(" ", 2)
    except Exception:
        return "", "", {}
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            headers[name.decode("latin-1").strip().lower()] = \
                value.decode("latin-1").strip()
    return method, target, headers


def _normalize_host(value: str) -> str:
    """去掉端口、末尾点并小写化，得到可比较的主机名。"""
    value = value.strip().lower().rstrip(".")
    if value.startswith("["):           # [::1]:9443
        end = value.find("]")
        return value[1:end] if end > 0 else value
    if value.count(":") == 1:           # host:port
        host, _, port = value.partition(":")
        if port.isdigit():
            return host
    return value


def _family_of_peer(peer) -> str:
    host = str(peer[0])
    if host.startswith("::ffff:") or ":" not in host:
        return "ipv4"
    return "ipv6"


def _default_family_cfg() -> dict:
    return {
        "handshake_delay_ms": 0,
        "cert_mismatch": False,
        "disconnect_after_receipt": False,
    }


class SampleCloud:
    def __init__(self, port: int, ca: CertificateAuthority,
                 registry) -> None:
        self.port = port
        self._ca = ca
        self._registry = registry

        self._ctx_lock = threading.Lock()
        self._normal_ctxs: dict[str, ssl.SSLContext] = {}
        self._mismatch_ctxs: dict[str, ssl.SSLContext] = {}
        self._base_mismatch_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._base_mismatch_ctx.load_cert_chain(
            ca.mismatch["cert"], ca.mismatch["key"])

        self._scenario_lock = threading.Lock()
        self._scenario = {
            "ipv4": _default_family_cfg(),
            "ipv6": _default_family_cfg(),
        }

        self._counts_lock = threading.Lock()
        self._counts: dict[str, dict[str, int]] = {}
        self._rejections: dict[str, int] = {}
        self._accepted = 0
        self._accepted_lock = threading.Lock()

        self.listeners: list[dict] = []
        self._stop_event = threading.Event()
        self._listener_socks: list[socket.socket] = []

    @property
    def accepted_connections(self) -> int:
        """已接受（已固定路由快照）的连接数，供自测同步使用。"""
        with self._accepted_lock:
            return self._accepted

    def stop(self) -> None:
        """关闭监听套接字并让接受线程退出（进程关停时调用）。"""
        self._stop_event.set()
        for s in self._listener_socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            _close(s)
        self._listener_socks.clear()

    # ---- 当次演练配置与实收统计 -------------------------------------

    def set_scenario(self, scenario: dict) -> None:
        with self._scenario_lock:
            for fam in ("ipv4", "ipv6"):
                if fam in scenario:
                    self._scenario[fam].update(scenario[fam])

    def _scenario_for(self, family: str) -> dict:
        with self._scenario_lock:
            return dict(self._scenario[family])

    def received_by_family(self, run_id: str) -> dict:
        with self._counts_lock:
            return dict(self._counts.get(run_id, {"ipv4": 0, "ipv6": 0}))

    def rejected_counts(self) -> dict:
        with self._counts_lock:
            return dict(self._rejections)

    def _reject(self, reason: str) -> None:
        with self._counts_lock:
            self._rejections[reason] = self._rejections.get(reason, 0) + 1
        print(f"[sample-cloud] rejected: {reason}", flush=True)

    # ---- 证书上下文（按服务名缓存，供旧版本快照继续使用）------------

    def _context_for(self, service_name: str,
                     mismatch: bool) -> ssl.SSLContext:
        cache = self._mismatch_ctxs if mismatch else self._normal_ctxs
        with self._ctx_lock:
            ctx = cache.get(service_name)
            if ctx is not None:
                return ctx
            if mismatch:
                ctx = self._base_mismatch_ctx
            else:
                paths = self._ca.issue(service_name)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(paths["cert"], paths["key"])
            cache[service_name] = ctx
            return ctx

    def prepare_route(self, snapshot: RouteTable) -> None:
        """为快照中出现的服务名预先备好证书上下文。

        在并发发布后，旧快照所用的上下文仍保留在缓存中，
        因此正在握手的连接不受新版本影响。
        """
        for name in snapshot.services:
            self._context_for(name, mismatch=False)
            self._context_for(name, mismatch=True)

    def _resolve_route(self, snapshot: RouteTable, service_name: str | None,
                       family: str) -> tuple[dict | None, str | None]:
        """按快照为 (SNI, 地址族) 选择登记处理器；不可路由时返回原因。"""
        fams = snapshot.families_for(service_name)
        if service_name is None or fams is None:
            return None, "sni_not_routable"
        if family not in fams:
            return None, f"{family}_unavailable"
        return {
            "service_name": service_name,
            "family": family,
            "route_version": snapshot.version,
            "route_generation": snapshot.generation,
        }, None

    # ---- 监听 --------------------------------------------------------

    def start(self, bind_v6: str = "::", bind_v4: str = "0.0.0.0") -> None:
        if self._listen_dual(bind_v6):
            return
        self._listen(socket.AF_INET6, bind_v6, "ipv6")
        self._listen(socket.AF_INET, bind_v4, "ipv4")

    def _listen_dual(self, addr: str) -> bool:
        """单个双栈套接字同时接受两族连接。"""
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind((addr, self.port))
            s.listen(64)
        except Exception as exc:
            print(f"[sample-cloud] dual-stack listen on [{addr}]:{self.port} "
                  f"failed: {exc}; falling back to separate sockets",
                  flush=True)
            return False
        self.listeners.append(
            {"mode": "dual-stack", "addr": addr, "port": self.port})
        self._listener_socks.append(s)
        threading.Thread(target=self._accept_loop, args=(s,),
                         daemon=True, name="accept-dual").start()
        print(f"[sample-cloud] dual-stack listening on [{addr}]:{self.port}",
              flush=True)
        return True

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
        self.listeners.append(
            {"mode": label, "addr": addr, "port": self.port})
        self._listener_socks.append(s)
        threading.Thread(target=self._accept_loop, args=(s,),
                         daemon=True, name=f"accept-{label}").start()
        print(f"[sample-cloud] {label} listening on [{addr}]:{self.port}",
              flush=True)

    def _accept_loop(self, lsock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                conn, peer = lsock.accept()
            except OSError:
                return
            if self._stop_event.is_set():
                _close(conn)
                return
            threading.Thread(target=self._handle, args=(conn, peer),
                             daemon=True,
                             name=f"conn-{_family_of_peer(peer)}").start()

    # ---- 单连接处理 ---------------------------------------------------

    def _handle(self, conn: socket.socket, peer) -> None:
        conn.settimeout(30)
        family = _family_of_peer(peer)
        # 握手开始即固定路由快照与当次场景；新发布不影响本连接。
        snapshot = self._registry.snapshot()
        with self._accepted_lock:
            self._accepted += 1
        cfg = self._scenario_for(family)
        self.prepare_route(snapshot)
        state: dict = {"sni": None, "handler": None, "reason": None}
        sni_lock = threading.Lock()

        def sni_callback(sslsock, server_name, sslctx):
            try:
                name = (normalize_service_name(server_name)
                        if server_name else None)
            except ValueError:
                name = None
            with sni_lock:
                state["sni"] = name
                # 证书与登记处理器都由握手开始时固定的快照选定。
                handler, reason = self._resolve_route(snapshot, name, family)
                if handler is None:
                    state["reason"] = reason
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                sslsock.context = self._context_for(
                    name, mismatch=bool(cfg.get("cert_mismatch")))
                state["handler"] = handler
                return None

        try:
            delay = cfg.get("handshake_delay_ms", 0) / 1000
            if delay > 0:
                time.sleep(delay)  # 模拟握手耗时（快照已在睡眠前固定）
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self._ca.mismatch["cert"],
                                self._ca.mismatch["key"])
            ctx.sni_callback = sni_callback
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
            except Exception:
                if state["reason"]:
                    self._reject(state["reason"])
                _close(conn)  # 对端可能已取消本次尝试
                return
            with tls:
                handler = state.get("handler")
                if handler is None:  # 理论上不会发生：握手已拒绝
                    return
                self._serve_registration(tls, handler, cfg)
        except Exception as exc:
            print(f"[sample-cloud] connection error: "
                  f"{type(exc).__name__}: {exc}", flush=True)
        finally:
            _close(conn)

    def _serve_registration(self, tls: ssl.SSLSocket, handler: dict,
                            cfg: dict) -> None:
        family = handler["family"]
        sni = handler["service_name"]
        msg = _read_http_message(tls)
        if msg is None:
            return
        head, body = msg
        method, target, headers = _parse_http_head(head)
        host = _normalize_host(headers.get("host", ""))
        if not host:
            self._reject("missing_host_header")
            self._reply(tls, 400, {"status": "rejected",
                                   "reason": "missing_host_header"})
            return
        if host != sni:
            # 样例端只接受 HTTP Host 与 SNI 一致（且 Host 即所选服务）的
            # 请求；不一致的请求被拒绝，且不计入登记。
            self._reject("host_sni_mismatch")
            self._reply(tls, 421, {
                "status": "rejected",
                "reason": "host_sni_mismatch",
                "sni": sni,
                "host": host,
            })
            return
        if method != "POST" or target.split("?", 1)[0] != "/register":
            self._reject("bad_request_target")
            self._reply(tls, 404, {"status": "rejected",
                                   "reason": "not_found"})
            return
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
        self._reply(tls, 200, {
            "status": "registered",
            "run_id": run_id,
            "device_id": payload.get("device_id"),
            "service": sni,
            "via": family,
            "route_version": handler["route_version"],
            "route_generation": handler["route_generation"],
        }, close=True)

    @staticmethod
    def _reply(tls, status: int, payload: dict, close: bool = True) -> None:
        reasons = {200: "OK", 400: "Bad Request", 404: "Not Found",
                   421: "Misdirected Request"}
        body = json.dumps(payload).encode()
        tls.sendall(
            f"HTTP/1.1 {status} {reasons.get(status, 'Error')}\r\n".encode()
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + (b"Connection: close\r\n" if close else b"")
            + b"\r\n" + body
        )
