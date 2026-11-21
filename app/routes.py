"""路由表：服务名 -> 双栈可用性，带不可变版本快照。

语义（与需求对应）：
- 只接受一次原子提交的完整路由表；提交内容先整体校验，校验不通过时
  **版本号不变、现有路由不变**。
- 每次成功提交产生一个新版本号（单调递增）和一个不可变快照。
- 连接在**握手开始时**取快照并固定使用；发布新路由后，正在握手的连接
  继续用旧版本，下一次握手才读到新版本。
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass

# 服务名按 DNS 主机名约束：标签仅字母数字与连字符，长度合规。
_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

MAX_SERVICES = 8


class RouteError(ValueError):
    """路由提交校验失败（整体拒绝，版本号不变）。"""


def normalize_service_name(name: object) -> str:
    if not isinstance(name, str):
        raise RouteError("服务名必须是字符串")
    name = name.strip().rstrip(".").lower()
    if not name:
        raise RouteError("服务名不能为空")
    if len(name) > 253:
        raise RouteError(f"服务名过长：{name}")
    labels = name.split(".")
    if len(labels) < 2:
        raise RouteError(f"服务名应为完整主机名（含至少一个点）：{name}")
    for label in labels:
        if not _LABEL.match(label):
            raise RouteError(f"服务名含非法标签：{name}")
    return name


@dataclass(frozen=True)
class RouteTable:
    """一个不可变的路由版本快照。"""

    version: int
    # 服务名 -> frozenset({'ipv4', 'ipv6'})，空集合表示两族都不可用
    services: dict[str, frozenset]
    generation: int

    def families_for(self, service_name: str | None) -> frozenset | None:
        """返回该服务名在快照中的可用地址族；服务名未发布返回 None。"""
        if service_name is None:
            return None
        return self.services.get(service_name.rstrip(".").lower())


class RouteRegistry:
    """线程安全的路由表发布器。版本号仅在提交校验通过后递增。"""

    def __init__(self, initial_services: dict[str, set[str]] | None = None):
        self._lock = threading.Lock()
        services = {name: frozenset(fams)
                    for name, fams in (initial_services or {}).items()}
        # 种子路由本身算第 1 版；空表为第 0 版。
        initial_version = 1 if services else 0
        self._generation = initial_version
        self._version = initial_version
        self._snapshot = RouteTable(
            initial_version, services, self._generation)

    @property
    def generation(self) -> int:
        """单调递增的发布代数；握手开始时读取。"""
        with self._lock:
            return self._generation

    def snapshot(self) -> RouteTable:
        with self._lock:
            return self._snapshot

    def publish(self, services: list[dict]) -> RouteTable:
        """原子替换整张路由表。

        services: [{'service_name': str, 'ipv4': bool, 'ipv6': bool}, ...]
        任意一项校验失败即整体拒绝（RouteError），版本号与路由不变。
        """
        with self._lock:
            # 先在锁内完成全部校验与构造，再一次性替换快照。
            if not isinstance(services, list) or not services:
                raise RouteError("services 不能为空，需一次提交全部服务")
            if len(services) > MAX_SERVICES:
                raise RouteError(f"一次最多发布 {MAX_SERVICES} 个服务")

            parsed: dict[str, frozenset] = {}
            for item in services:
                if not isinstance(item, dict):
                    raise RouteError("services 每项必须是对象")
                name = normalize_service_name(item.get("service_name"))
                if name in parsed:
                    raise RouteError(f"服务名重复：{name}")
                ipv4 = item.get("ipv4")
                ipv6 = item.get("ipv6")
                if not isinstance(ipv4, bool) or not isinstance(ipv6, bool):
                    raise RouteError(f"{name}: ipv4/ipv6 必须是布尔值")
                fams = set()
                if ipv4:
                    fams.add("ipv4")
                if ipv6:
                    fams.add("ipv6")
                parsed[name] = frozenset(fams)

            # 提交校验全部通过，才生成新版本。
            self._version += 1
            self._generation += 1
            self._snapshot = RouteTable(
                self._version, parsed, self._generation)
            return self._snapshot
