"""端到端自测：SNI 虚拟主机路由 + 双栈登记演练。

不依赖 HTTP 框架，直接起样例云端，用原始 TLS 套接字核对：
- 同一双栈监听上按 SNI 选择证书；
- 路由按服务名与地址族判定可用性；
- Host 与 SNI 不一致的请求被拒绝且不计入登记；
- 握手开始时固定路由版本（发布新路由不改变在途连接）；
- 提交校验失败时版本号不变。

运行：python3 -m tests.selftest   （需先 pip install -r requirements.txt）
"""
from __future__ import annotations

import json
import socket
import ssl
import sys
import tempfile
import threading
import time

from app.certs import CertificateAuthority
from app.routes import RouteError, RouteRegistry
from app.sample_server import SampleCloud


def free_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind(("::", 0))
        return s.getsockname()[1]


def make_client_ctx(ca: CertificateAuthority) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca.ca_pem)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def tls_connect(addr: str, family: str, port: int,
                ctx: ssl.SSLContext, sni: str | None,
                timeout: float = 5.0) -> ssl.SSLSocket:
    const = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    sock = socket.create_connection((addr, port), timeout=timeout)
    sock.settimeout(timeout)
    return ctx.wrap_socket(sock, server_hostname=sni)


def exchange(tls: ssl.SSLSocket, host: str, run_id: str,
             length_hint: int = 65536) -> dict:
    body = json.dumps({"device_id": "selftest", "run_id": run_id}).encode()
    tls.sendall(
        b"POST /register HTTP/1.1\r\n"
        + f"Host: {host}\r\n".encode()
        + b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode()
        + b"Connection: close\r\n\r\n" + body)
    data = b""
    while True:
        chunk = tls.recv(length_hint)
        if not chunk:
            break
        data += chunk
        head, sep, resp = data.partition(b"\r\n\r\n")
        if sep and b"Content-Length:" in head:
            n = int(head.split(b"Content-Length:")[1].split(b"\r\n")[0])
            if len(resp) >= n:
                return {"status": int(head.split()[1]),
                        "body": json.loads(resp[:n])}
    raise AssertionError("incomplete response")


def expect_handshake_failure(addr, family, port, ctx, sni) -> None:
    try:
        tls_connect(addr, family, port, ctx, sni).close()
    except ssl.SSLError:
        return
    raise AssertionError(f"expected handshake failure for {sni} over {family}")


def main() -> int:
    ca = CertificateAuthority(tempfile.mkdtemp(prefix="selftest-certs-"))
    reg = RouteRegistry({
        "alpha.example.com": {"ipv4", "ipv6"},
        "beta.example.com": {"ipv6"},
    })
    port = free_port()
    cloud = SampleCloud(port, ca, reg)
    cloud.prepare_route(reg.snapshot())
    cloud.start("::", "0.0.0.0")
    ctx = make_client_ctx(ca)
    v4, v6 = "127.0.0.1", "::1"
    checks = 0

    # 1. SNI 证书选择：同一监听上两个服务名各拿自己的证书
    for sni, fam, addr in (("alpha.example.com", "ipv6", v6),
                           ("beta.example.com", "ipv6", v6),
                           ("alpha.example.com", "ipv4", v4)):
        tls = tls_connect(addr, fam, port, ctx, sni)
        san = [v for k, v in tls.getpeercert()["subjectAltName"] if k == "DNS"]
        assert san == [sni], (sni, san)
        tls.close()
        checks += 1
    print("[ok] SNI 在同端口双栈监听上选择对应证书")

    # 2. 快照中不存在 / 该地址族不可用 -> 握手失败
    expect_handshake_failure(v4, "ipv4", port, ctx, "unknown.example.com")
    expect_handshake_failure(v4, "ipv4", port, ctx, "beta.example.com")  # 仅 v6
    expect_handshake_failure(v6, "ipv6", port, ctx, "unknown.example.com")
    # 无 SNI：客户端用不校验证书名的上下文发起
    no_sni_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    no_sni_ctx.check_hostname = False
    no_sni_ctx.verify_mode = ssl.CERT_NONE
    expect_handshake_failure(v4, "ipv4", port, no_sni_ctx, None)
    checks += 1
    print("[ok] 未发布服务名 / 该族不可用 / 无 SNI 均握手失败")

    # 3. 正常登记：Host 与 SNI 一致 -> 计入并按族统计
    tls = tls_connect(v6, "ipv6", port, ctx, "alpha.example.com")
    r = exchange(tls, "alpha.example.com", "run-ok")
    tls.close()
    assert r["status"] == 200 and r["body"]["service"] == "alpha.example.com"
    assert r["body"]["via"] == "ipv6"
    assert r["body"]["route_version"] == reg.snapshot().version
    time.sleep(0.1)
    assert cloud.received_by_family("run-ok") == {"ipv4": 0, "ipv6": 1}
    checks += 1
    print("[ok] Host 与 SNI 一致时登记成功，实收计入 IPv6")

    # 4. Host 与 SNI 不一致 -> 421 拒绝且不计入
    tls = tls_connect(v4, "ipv4", port, ctx, "alpha.example.com")
    r = exchange(tls, "beta.example.com", "run-bad")
    tls.close()
    assert r["status"] == 421 and r["body"]["reason"] == "host_sni_mismatch"
    time.sleep(0.1)
    assert cloud.received_by_family("run-bad") == {"ipv4": 0, "ipv6": 0}
    assert cloud.rejected_counts().get("host_sni_mismatch")
    checks += 1
    print("[ok] Host 与 SNI 不一致时返回 421 且不计入登记")

    # 5. 握手开始时固定版本：在途连接使用旧版本
    result: dict = {}

    def inflight():
        tls = tls_connect(v6, "ipv6", port, ctx, "alpha.example.com")
        r = exchange(tls, "alpha.example.com", "run-inflight")
        tls.close()
        result["resp"] = r

    # 通过握手延时保证发布发生在快照固定之后、握手回调之前
    cloud.set_scenario({"ipv6": {"handshake_delay_ms": 800}})
    old_version = reg.snapshot().version
    accepted_before = cloud.accepted_connections
    t = threading.Thread(target=inflight)
    t.start()
    deadline = time.monotonic() + 5
    while (cloud.accepted_connections <= accepted_before
           and time.monotonic() < deadline):
        time.sleep(0.01)
    assert cloud.accepted_connections > accepted_before, "connection not accepted"
    new_snap = reg.publish([
        {"service_name": "alpha.example.com", "ipv4": True, "ipv6": False}])
    assert new_snap.version == old_version + 1
    t.join(10)
    assert result["resp"]["body"]["route_version"] == old_version, result
    assert result["resp"]["body"]["via"] == "ipv6"
    cloud.set_scenario({"ipv6": {"handshake_delay_ms": 0}})
    # 下一次握手读到新版本：IPv6 已被移除
    tls = tls_connect(v4, "ipv4", port, ctx, "alpha.example.com")
    r = exchange(tls, "alpha.example.com", "run-next")
    tls.close()
    assert r["body"]["route_version"] == new_snap.version
    assert r["body"]["via"] == "ipv4"
    expect_handshake_failure(v6, "ipv6", port, ctx, "alpha.example.com")
    checks += 1
    print("[ok] 在途连接用旧版本，下一次握手读新版本")

    # 6. 提交校验失败：版本号与路由不变
    before = reg.snapshot()
    for bad in (
        [{"service_name": "bad_name", "ipv4": True, "ipv6": True}],
        [{"service_name": "a.example.com", "ipv4": True, "ipv6": True},
         {"service_name": "A.example.com.", "ipv4": False, "ipv6": True}],
        [{"service_name": "a.example.com", "ipv4": "yes", "ipv6": True}],
        [],
    ):
        try:
            reg.publish(bad)
        except RouteError:
            pass
        else:
            raise AssertionError(f"expected RouteError for {bad!r}")
    after = reg.snapshot()
    assert after.version == before.version
    assert after.services == before.services
    checks += 1
    print("[ok] 提交校验失败时路由版本号不变")

    print(f"selftest passed: {checks} groups")
    cloud.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
