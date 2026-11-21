"""FastAPI 装配：设备首次登记双栈竞速演练（SNI 虚拟主机路由版）。

- POST /routes   原子提交两个（或更多）服务名及各自 IPv4/IPv6 可用性
- POST /register 选择服务名，执行一次演练
- GET  /routes   查看当前路由版本与内容
- GET  /healthz  样例端监听状态
- GET  /         跳转到 /docs

同一进程内：
- 样例云端（SampleCloud）在同一双栈监听上按 TLS SNI 选择证书与登记处理器；
- 设备端逻辑（client.run_device_registration）以所选服务名作 SNI/Host，
  按规则竞速并只发一次登记。
"""
from __future__ import annotations

import os
import ssl
import tempfile
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, StrictBool

from . import client
from .certs import CertificateAuthority
from .routes import RouteError, RouteRegistry, normalize_service_name
from .sample_server import SampleCloud

SAMPLE_PORT = int(os.getenv("SAMPLE_PORT", "9443"))
V6_TARGET = os.getenv("V6_TARGET", "::1")
V4_TARGET = os.getenv("V4_TARGET", "127.0.0.1")
BIND_V6 = os.getenv("BIND_V6", "::")
BIND_V4 = os.getenv("BIND_V4", "0.0.0.0")

# 未显式发布过路由时的默认种子（两个服务名，均双栈可用）。
DEFAULT_SERVICES = {
    "device-reg.example.com": {"ipv4", "ipv6"},
    "fleet-reg.example.com": {"ipv4", "ipv6"},
}

_state: dict = {}
_run_lock = threading.Lock()  # 演练串行执行，避免当次配置互相覆盖


@asynccontextmanager
async def lifespan(app: FastAPI):
    tmp = tempfile.mkdtemp(prefix="rehearsal-certs-")
    ca = CertificateAuthority(tmp)
    registry = RouteRegistry(DEFAULT_SERVICES)

    cloud = SampleCloud(SAMPLE_PORT, ca, registry)
    cloud.prepare_route(registry.snapshot())
    cloud.start(BIND_V6, BIND_V4)

    # 设备端 TLS 上下文：信任演练 CA，强制证书与主机名校验
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca.ca_pem)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    # SNI 由本次请求所选服务名决定；不设置默认 server_hostname
    _state["cloud"] = cloud
    _state["registry"] = registry
    _state["ca"] = ca
    _state["client_ctx"] = ctx
    try:
        yield
    finally:
        cloud.stop()


app = FastAPI(
    title="设备首次登记双栈竞速演练（SNI 虚拟主机）",
    description=(
        "先用 POST /routes 原子提交服务名及双栈可用性，再在 POST /register "
        "选择服务名执行演练。样例云端在同一双栈监听上按 TLS SNI 选择证书与"
        "登记处理器；设备端以所选服务名做 SNI 与证书校验，HTTP Host 必须与 "
        "SNI 一致，不一致的请求被拒绝且不计入登记。回包给出路由版本、实际"
        "服务与两族实收次数。"
    ),
    version="2.0.0",
    lifespan=lifespan,
)


class ServiceRoute(BaseModel):
    service_name: str = Field(..., description="服务名（完整主机名，SNI 用）")
    ipv4: StrictBool = Field(..., description="该服务是否可通过 IPv4 提供")
    ipv6: StrictBool = Field(..., description="该服务是否可通过 IPv6 提供")


class RoutesRequest(BaseModel):
    services: list[ServiceRoute] = Field(
        ..., min_length=1, description="完整路由表，一次原子提交（覆盖旧表）")


class RegisterRequest(BaseModel):
    device_id: str = Field("dev-0001", description="设备编号")
    service_name: str | None = Field(
        None, description="本次选择的服务名；省略则取当前路由表中的第一个")
    ipv6_handshake_delay_ms: int = Field(
        0, ge=0, le=20000, description="IPv6 样例端 TLS 握手延时（毫秒）")
    ipv4_handshake_delay_ms: int = Field(
        0, ge=0, le=20000, description="IPv4 样例端 TLS 握手延时（毫秒）")
    ipv6_cert_mismatch: bool = Field(
        False, description="IPv6 样例端使用名称不符的证书")
    ipv4_cert_mismatch: bool = Field(
        False, description="IPv4 样例端使用名称不符的证书")
    ipv6_disconnect_after_receipt: bool = Field(
        False, description="IPv6 样例端收齐登记后断开（不发回执）")
    ipv4_disconnect_after_receipt: bool = Field(
        False, description="IPv4 样例端收齐登记后断开（不发回执）")
    host_header_override: str | None = Field(
        None,
        description=("故障注入：故意让 HTTP Host 与 SNI 不一致。"
                     "样例端应返回 421 且不计入登记。"))


@app.get("/", include_in_schema=False)
def index():
    return RedirectResponse("/docs")


@app.get("/healthz", summary="样例端监听状态")
def healthz():
    cloud: SampleCloud = _state["cloud"]
    snap = _state["registry"].snapshot()
    return {
        "ok": True,
        "listeners": cloud.listeners,
        "targets": {
            "ipv6": [V6_TARGET, SAMPLE_PORT],
            "ipv4": [V4_TARGET, SAMPLE_PORT],
        },
        "route_version": snap.version,
        "services": sorted(snap.services),
    }


def _snapshot_report(snap) -> dict:
    return {
        "route_version": snap.version,
        "generation": snap.generation,
        "services": [
            {
                "service_name": name,
                "ipv4": "ipv4" in fams,
                "ipv6": "ipv6" in fams,
            }
            for name, fams in sorted(snap.services.items())
        ],
    }


@app.get("/routes", summary="查看当前路由版本与内容")
def get_routes():
    return _snapshot_report(_state["registry"].snapshot())


@app.post("/routes", summary="原子提交完整路由表（失败则版本号不变）")
def post_routes(req: RoutesRequest):
    registry: RouteRegistry = _state["registry"]
    cloud: SampleCloud = _state["cloud"]
    try:
        snap = registry.publish(
            [s.model_dump() for s in req.services])
    except RouteError as exc:
        # 校验未通过：registry.publish 未改动版本号与快照
        raise HTTPException(status_code=422, detail={
            "error": str(exc),
            "route_version": registry.snapshot().version,
        })
    # 为新版本中的服务名预先备好证书上下文（旧版本上下文保留，
    # 正在握手的连接继续使用其握手开始时的快照）。
    cloud.prepare_route(snap)
    return _snapshot_report(snap)


@app.post("/register", summary="执行一次设备首次登记演练")
def register(req: RegisterRequest):
    registry: RouteRegistry = _state["registry"]
    snap = registry.snapshot()
    if not snap.services:
        raise HTTPException(
            status_code=409, detail="路由表为空，请先 POST /routes")

    if req.service_name:
        try:
            service_name = normalize_service_name(req.service_name)
        except RouteError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    else:
        service_name = sorted(snap.services)[0]
    families = snap.families_for(service_name)
    if families is None:
        raise HTTPException(status_code=404, detail={
            "error": f"服务名未在路由表中发布：{service_name}",
            "route_version": snap.version,
            "services": sorted(snap.services),
        })

    if not _run_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="已有演练在进行，请稍后重试")
    try:
        cloud: SampleCloud = _state["cloud"]
        cloud.set_scenario({
            "ipv6": {
                "handshake_delay_ms": req.ipv6_handshake_delay_ms,
                "cert_mismatch": req.ipv6_cert_mismatch,
                "disconnect_after_receipt": req.ipv6_disconnect_after_receipt,
            },
            "ipv4": {
                "handshake_delay_ms": req.ipv4_handshake_delay_ms,
                "cert_mismatch": req.ipv4_cert_mismatch,
                "disconnect_after_receipt": req.ipv4_disconnect_after_receipt,
            },
        })
        rejected_before = cloud.rejected_counts()
        report = client.run_device_registration(
            req.device_id,
            _state["client_ctx"],
            service_name,
            {"ipv6": (V6_TARGET, SAMPLE_PORT),
             "ipv4": (V4_TARGET, SAMPLE_PORT)},
            families,
            host_header_override=req.host_header_override,
        )
        time.sleep(0.05)  # 等样例端连接线程把当次计数落账
        by_family = cloud.received_by_family(report["run_id"])
        rejected_after = cloud.rejected_counts()
        report["server_received_total"] = sum(by_family.values())
        report["server_received_by_family"] = by_family
        report["server_rejected_this_run"] = {
            k: rejected_after.get(k, 0) - rejected_before.get(k, 0)
            for k in rejected_after
            if rejected_after.get(k, 0) - rejected_before.get(k, 0)
        }
        report["route_version_at_request"] = snap.version
        return report
    finally:
        _run_lock.release()
