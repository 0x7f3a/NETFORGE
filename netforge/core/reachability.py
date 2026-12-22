"""Graph-based reachability engine for the abstract NETFORGE network model.

The engine answers one question deterministically: *can a flow from device A
to service S on device B pass through the modelled topology?*  It never sends
traffic and never touches real systems.

Model summary
-------------
* Switches forward frames inside VLANs.  Access ports accept and send
  untagged frames in one VLAN; trunk ports carry the VLANs in
  ``trunk_vlans`` plus an optional native VLAN (sent untagged).
* Virtual segments and access points are unmanaged Layer 2 bridges.
* Routers and firewalls terminate Layer 2 and route between connected subnets
  and static routes (longest prefix match, connected routes win ties).
* Firewalls always filter.  Routers filter only when they have ACL rules.
  Rules are evaluated in order; the first match wins, otherwise the device
  default action applies.
* IDS sensors are passive.  A sensor monitors the Layer 2 domain (switch VLAN
  or unmanaged segment) of the port it is connected to.
"""
from __future__ import annotations

import ipaddress
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from .models import (
    ANY_SERVICE,
    HOST_KINDS,
    L2_KINDS,
    ROUTING_KINDS,
    Device,
    FirewallRule,
    Interface,
    Project,
    Service,
    parse_network,
    valid_ipv4,
)

MAX_HOPS = 48


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class PathStep:
    device_id: str
    device_name: str
    kind: str
    ingress_iface: str = ""
    egress_iface: str = ""
    mechanism: str = "originate"  # originate | l2 | route | firewall | acl | deliver | deny
    vlan: int | None = None
    rule_id: str = ""
    rule_name: str = ""
    inspected: bool = False
    logged: bool = False
    monitored: bool = False
    note: str = ""
    dnat_from: str = ""  # destination address before DNAT
    dnat_to: str = ""  # destination address after DNAT
    snat_from: str = ""  # source address before SNAT
    snat_to: str = ""  # source address after SNAT

    def to_dict(self) -> dict:
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "kind": self.kind,
            "ingress_iface": self.ingress_iface,
            "egress_iface": self.egress_iface,
            "mechanism": self.mechanism,
            "vlan": self.vlan,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "inspected": self.inspected,
            "logged": self.logged,
            "monitored": self.monitored,
            "note": self.note,
            "dnat_from": self.dnat_from,
            "dnat_to": self.dnat_to,
            "snat_from": self.snat_from,
            "snat_to": self.snat_to,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PathStep":
        return cls(**{k: data.get(k, getattr(cls, k, "")) for k in cls.__dataclass_fields__})


@dataclass
class PathResult:
    reachable: bool
    src_device: str
    dst_device: str
    dst_ip: str = ""
    src_ip: str = ""
    return_blocked: bool = False
    service_name: str = "any"
    service_port: int = 0
    service_protocol: str = "any"
    steps: list[PathStep] = field(default_factory=list)
    blocked_at: str = ""
    blocked_reason: str = ""
    blocked_rule: str = ""
    inspected: bool = False
    logged: bool = False
    monitored: bool = False
    zones_crossed: list[str] = field(default_factory=list)
    node_ids: list[str] = field(default_factory=list)
    link_ids: list[str] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return self.monitored or self.logged

    @property
    def service_label(self) -> str:
        return service_label(self.service_name, self.service_port, self.service_protocol)

    def to_dict(self) -> dict:
        return {
            "reachable": self.reachable,
            "src_device": self.src_device,
            "dst_device": self.dst_device,
            "dst_ip": self.dst_ip,
            "src_ip": self.src_ip,
            "return_blocked": self.return_blocked,
            "service_name": self.service_name,
            "service_port": self.service_port,
            "service_protocol": self.service_protocol,
            "steps": [s.to_dict() for s in self.steps],
            "blocked_at": self.blocked_at,
            "blocked_reason": self.blocked_reason,
            "blocked_rule": self.blocked_rule,
            "inspected": self.inspected,
            "logged": self.logged,
            "monitored": self.monitored,
            "zones_crossed": list(self.zones_crossed),
            "node_ids": list(self.node_ids),
            "link_ids": list(self.link_ids),
        }


@dataclass
class PolicyContext:
    src_zone: str
    src_ip: str
    dst_zone: str
    dst_ip: str
    service_name: str = ANY_SERVICE
    service_port: int = 0
    service_protocol: str = "any"


@dataclass
class PolicyDecision:
    allowed: bool
    matched: bool  # True when an explicit rule matched
    rule: FirewallRule | None
    rule_name: str
    logged: bool


@dataclass(frozen=True)
class _Adj:
    link_id: str
    local_iface: str
    peer_id: str
    peer_iface: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def any_service() -> Service:
    """Pseudo service that matches only rules explicitly open for any service."""
    return Service(id="any", name=ANY_SERVICE, port=0, protocol="any", enabled=True, exposure="internal")


def service_label(name: str, port: int, protocol: str = "") -> str:
    if name == ANY_SERVICE:
        return "any service"
    if protocol and protocol != "any":
        return f"{name.upper()}/{port} {protocol}"
    return f"{name.upper()}/{port}"


def _match_cidrs(cidrs: Iterable[str], ip: str) -> bool:
    cidrs = list(cidrs)
    if not cidrs:
        return True
    if not ip:
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    for cidr in cidrs:
        net = parse_network(cidr)
        if net is not None and addr in net:
            return True
    return False


def rule_matches(rule: FirewallRule, ctx: PolicyContext) -> bool:
    """Return True when *rule* matches the flow described by *ctx*."""
    if not rule.enabled:
        return False
    if rule.src_zones and "any" not in rule.src_zones and ctx.src_zone not in rule.src_zones:
        return False
    if not _match_cidrs(rule.src_cidrs, ctx.src_ip):
        return False
    if rule.dst_zones and "any" not in rule.dst_zones and ctx.dst_zone not in rule.dst_zones:
        return False
    if not _match_cidrs(rule.dst_cidrs, ctx.dst_ip):
        return False
    svc_rules = [s for s in rule.services if s]
    if ctx.service_name == ANY_SERVICE:
        # An unspecified flow matches only rules that are open for any service.
        if svc_rules and "any" not in svc_rules:
            return False
        if rule.protocol not in ("any", ""):
            return False
        return True
    if svc_rules and "any" not in svc_rules:
        port_text = str(ctx.service_port)
        if not any(s == ctx.service_name or s == port_text for s in svc_rules):
            return False
    if rule.protocol not in ("any", ""):
        if rule.protocol.lower() != ctx.service_protocol.lower():
            return False
    return True


def evaluate_policy(device: Device, ctx: PolicyContext) -> PolicyDecision:
    """Evaluate the ordered rule set of *device* for *ctx*."""
    for rule in device.rules:
        if rule_matches(rule, ctx):
            return PolicyDecision(
                allowed=rule.action == "allow",
                matched=True,
                rule=rule,
                rule_name=rule.name,
                logged=bool(rule.logging),
            )
    return PolicyDecision(
        allowed=device.default_action == "allow",
        matched=False,
        rule=None,
        rule_name="",
        logged=bool(device.logging),
    )


def describe_rule(rule: FirewallRule, project: Project | None = None) -> str:
    """One-line human-readable description of a rule."""

    def zone_names(ids: list[str]) -> list[str]:
        if not ids or "any" in ids:
            return ["any"]
        return [project.zone_name(z) if project else z for z in ids]

    def side(zones: list[str], cidrs: list[str]) -> str:
        z = zone_names(zones)
        parts: list[str] = []
        if z != ["any"]:
            parts.extend(z)
        if cidrs:
            parts.extend(cidrs)
        return ", ".join(parts) if parts else "any"

    src = side(rule.src_zones, rule.src_cidrs)
    dst = side(rule.dst_zones, rule.dst_cidrs)
    svcs = ", ".join(rule.services) if rule.services else "any"
    proto = rule.protocol if rule.protocol != "any" else "any protocol"
    log = "log on" if rule.logging else "log off"
    state = "" if rule.enabled else " (disabled)"
    return f"{rule.action.upper()} {src} → {dst} · services: {svcs} · {proto} · {log}{state}"


def rule_is_unrestricted_source(rule: FirewallRule) -> bool:
    zones = [z for z in rule.src_zones if z]
    return (not zones or "any" in zones) and not rule.src_cidrs


def rule_is_unrestricted_dest(rule: FirewallRule) -> bool:
    zones = [z for z in rule.dst_zones if z]
    return (not zones or "any" in zones) and not rule.dst_cidrs


def rule_is_any_service(rule: FirewallRule) -> bool:
    svcs = [s for s in rule.services if s]
    return not svcs or "any" in svcs


def describe_steps(steps: list[PathStep] | tuple[PathStep, ...]) -> str:
    """Render a path as ``A (eth0) → FW [rule X, inspected] → B``."""
    parts: list[str] = []
    for st in steps:
        seg = st.device_name
        if st.ingress_iface and st.egress_iface:
            seg += f" ({st.ingress_iface}→{st.egress_iface})"
        elif st.egress_iface:
            seg += f" ({st.egress_iface})"
        elif st.ingress_iface:
            seg += f" ({st.ingress_iface})"
        ann: list[str] = []
        if st.mechanism in ("firewall", "deliver"):
            if st.mechanism == "firewall" or st.rule_name or st.note:
                ann.append(f"rule {st.rule_name}" if st.rule_name else (st.note or "default allow"))
            if st.inspected:
                ann.append("inspected")
        elif st.mechanism == "acl":
            ann.append(f"ACL {st.rule_name}" if st.rule_name else (st.note or "ACL allow"))
        elif st.mechanism == "deny":
            ann.append(st.note or "denied")
        elif st.mechanism == "l2" and st.vlan:
            ann.append(f"VLAN {st.vlan}")
        if st.dnat_from and st.dnat_to:
            ann.append(f"DNAT {st.dnat_from}→{st.dnat_to}")
        if st.snat_from and st.snat_to:
            ann.append(f"SNAT {st.snat_from}→{st.snat_to}")
        if st.monitored:
            ann.append("monitored")
        if st.logged and st.mechanism not in ("deny",):
            ann.append("logged")
        if ann:
            seg += " [" + ", ".join(ann) + "]"
        parts.append(seg)
    return " → ".join(parts)


def describe_path(result: PathResult) -> str:
    text = describe_steps(result.steps)
    if result.reachable:
        return f"{text} · delivers {result.service_label}"
    tail = f" · BLOCKED at {result.blocked_at}"
    return text + tail


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


@dataclass
class _Blocked:
    device_id: str
    reason: str
    rule_name: str
    trace: tuple[PathStep, ...]
    links: tuple[str, ...]
    dst_ip: str
    return_blocked: bool = False

    @property
    def depth(self) -> int:
        return len(self.trace)


class ReachabilityEngine:
    """Pre-computed adjacency, VLAN monitoring map and path search."""

    def __init__(self, project: Project):
        self.project = project
        self.devices: dict[str, Device] = {d.id: d for d in project.devices}
        self._adj: dict[str, list[_Adj]] = {}
        self._adj_by_iface: dict[tuple[str, str], _Adj] = {}
        self.monitors: dict[str, set[int | None]] = {}
        self._build()

    # -- construction ------------------------------------------------------

    def _build(self) -> None:
        devs = self.devices
        for link in self.project.links:
            if not link.enabled:
                continue
            a, b = devs.get(link.a_device), devs.get(link.b_device)
            if a is None or b is None:
                continue
            ia, ib = a.iface(link.a_iface), b.iface(link.b_iface)
            if ia is None or ib is None or not ia.enabled or not ib.enabled:
                continue
            if (a.id, ia.name) in self._adj_by_iface or (b.id, ib.name) in self._adj_by_iface:
                continue
            ab = _Adj(link.id, ia.name, b.id, ib.name)
            ba = _Adj(link.id, ib.name, a.id, ia.name)
            self._adj.setdefault(a.id, []).append(ab)
            self._adj.setdefault(b.id, []).append(ba)
            self._adj_by_iface[(a.id, ia.name)] = ab
            self._adj_by_iface[(b.id, ib.name)] = ba

        for dev_id in self._adj:
            self._adj[dev_id].sort(
                key=lambda e: (
                    (self.devices[e.peer_id].name.lower(), e.local_iface, e.peer_iface, e.link_id)
                    if e.peer_id in self.devices
                    else ("", e.local_iface, e.peer_iface, e.link_id)
                )
            )

        # IDS coverage: sensor -> neighbour L2 device -> VLANs it observes.
        for dev in self.project.devices:
            if dev.kind != "ids":
                continue
            for e in self._adj.get(dev.id, []):
                peer = devs.get(e.peer_id)
                peer_if = peer.iface(e.peer_iface) if peer else None
                if peer is None or peer_if is None:
                    continue
                if peer.kind == "switch":
                    vlans = peer_if.allowed_vlans()
                    self.monitors.setdefault(peer.id, set()).update(vlans)
                elif peer.kind in ("segment", "access_point"):
                    self.monitors.setdefault(peer.id, set()).add(None)

    # -- monitoring --------------------------------------------------------

    def monitored_at(self, device_id: str, vlan: int | None) -> bool:
        vlans = self.monitors.get(device_id)
        if not vlans:
            return False
        return None in vlans or (vlan is not None and vlan in vlans)

    def ids_sensors(self) -> list[Device]:
        return [d for d in self.project.devices if d.kind == "ids"]

    # -- routing -----------------------------------------------------------

    def _route(self, dev: Device, dst_ip: str, ingress: str) -> tuple[Interface, str] | None:
        try:
            addr = ipaddress.IPv4Address(dst_ip)
        except ValueError:
            return None
        best_key: tuple[int, int, int] | None = None
        best: tuple[Interface, str] | None = None
        for idx, iface in enumerate(dev.interfaces):
            if iface.name == ingress or not iface.enabled or iface.mode != "routed":
                continue
            net = iface.network()
            if net is not None and addr in net:
                key = (net.prefixlen, 1, -idx)  # connected routes win ties
                if best_key is None or key > best_key:
                    best_key, best = key, (iface, f"connected route {net}")
        for ridx, route in enumerate(dev.routes):
            rnet = parse_network(route.destination) if route.destination else None
            if rnet is None or addr not in rnet:
                continue
            iface = dev.iface(route.interface)
            if iface is None or iface.name == ingress or not iface.enabled or iface.mode != "routed":
                continue
            if iface.network() is None:
                continue
            key = (rnet.prefixlen, 0, -ridx)
            if best_key is None or key > best_key:
                best_key, best = key, (iface, f"static route {rnet}")
        return best

    # -- public API --------------------------------------------------------

    def find_path(
        self,
        src_id: str,
        dst_id: str,
        service: Service | None = None,
        dst_ip: str | None = None,
    ) -> PathResult:
        """Find the shortest permitted path from *src_id* to *service* on *dst_id*."""
        svc = service or any_service()
        src = self.devices.get(src_id)
        dst = self.devices.get(dst_id)
        base = PathResult(
            reachable=False,
            src_device=src_id,
            dst_device=dst_id,
            service_name=svc.name,
            service_port=svc.port,
            service_protocol=svc.protocol,
        )
        if src is None or dst is None:
            base.blocked_reason = "Source or destination device does not exist."
            return base
        if src_id == dst_id:
            base.blocked_reason = "Source and destination are the same device."
            return base
        if not svc.enabled:
            base.blocked_reason = "Service is disabled."
            return base

        candidates = self._dst_ips(dst, svc, dst_ip)
        if not candidates:
            base.blocked_reason = f"{dst.name} has no routable interface for this service."
            return base

        best_blocked: _Blocked | None = None
        for ip in candidates:
            result, blocked = self._search(src, dst, svc, ip)
            if result is not None:
                return result
            if blocked is not None and (best_blocked is None or blocked.depth > best_blocked.depth):
                best_blocked = blocked
        if best_blocked is not None:
            base.dst_ip = best_blocked.dst_ip
            base.blocked_at = best_blocked.device_id
            base.blocked_reason = best_blocked.reason
            base.blocked_rule = best_blocked.rule_name
            base.return_blocked = best_blocked.return_blocked
            base.steps = list(best_blocked.trace)
            base.link_ids = list(best_blocked.links)
            self._fill_flags(base)
        else:
            base.blocked_reason = "No path exists in the topology."
        return base

    def _dst_ips(self, dst: Device, svc: Service, dst_ip: str | None) -> list[str]:
        if dst_ip:
            return [dst_ip]
        base = self._base_dst_ips(dst, svc)
        if not base:
            return []
        # A host that is the target of a DNAT rule can also be reached through the
        # published address (for example a firewall WAN address or public VIP).
        published: list[str] = []
        allowed = set(base)
        for dev in self.project.devices:
            if dev.kind not in ROUTING_KINDS or not dev.nat_rules:
                continue
            for rule in dev.nat_rules:
                if not rule.enabled or rule.kind != "dnat":
                    continue
                net = parse_network(rule.match) if rule.match else None
                if net is None or net.prefixlen != 32:
                    continue
                target = rule.translate_to.strip()
                if not valid_ipv4(target) or str(ipaddress.IPv4Address(target)) not in allowed:
                    continue
                vip = str(net.network_address)
                if vip not in published:
                    published.append(vip)
        return published + [ip for ip in base if ip not in published]

    def _base_dst_ips(self, dst: Device, svc: Service) -> list[str]:
        if svc.bound_to:
            iface = dst.iface(svc.bound_to)
            if iface is not None and iface.enabled and iface.mode == "routed" and iface.network() is not None:
                return [iface.ip]
            return []
        return [i.ip for i in dst.routed_interfaces()]

    def _fill_flags(self, result: PathResult) -> None:
        steps = result.steps
        result.inspected = any(s.inspected for s in steps)
        result.logged = any(s.logged for s in steps)
        result.monitored = any(s.monitored for s in steps)
        result.node_ids = list(dict.fromkeys(s.device_id for s in steps))
        zones: list[str] = []
        for st in steps:
            dev = self.devices.get(st.device_id)
            if dev is not None and dev.zone and dev.zone not in zones:
                zones.append(dev.zone)
        result.zones_crossed = zones

    def _result(self, ok: bool, src: Device, dst: Device, svc: Service, dst_ip: str,
                trace: tuple[PathStep, ...], links: tuple[str, ...], **extra: Any) -> PathResult:
        res = PathResult(
            reachable=ok,
            src_device=src.id,
            dst_device=dst.id,
            dst_ip=dst_ip,
            service_name=svc.name,
            service_port=svc.port,
            service_protocol=svc.protocol,
            steps=list(trace),
            link_ids=list(links),
        )
        for k, v in extra.items():
            setattr(res, k, v)
        self._fill_flags(res)
        return res

    def _dnat_target(self, dev: Device, ingress: str, dst_ip: str) -> str | None:
        """First enabled DNAT rule of *dev* that matches this ingress packet."""
        if not dev.nat_rules:
            return None
        try:
            addr = ipaddress.IPv4Address(dst_ip)
        except ValueError:
            return None
        for rule in dev.nat_rules:
            if not rule.enabled or rule.kind != "dnat":
                continue
            if rule.interface and rule.interface != ingress:
                continue
            net = parse_network(rule.match) if rule.match else None
            if net is None or addr not in net:
                continue
            target = rule.translate_to.strip()
            if valid_ipv4(target):
                return str(ipaddress.IPv4Address(target))
        return None

    def _snat_target(self, dev: Device, egress: str, src_ip: str) -> str | None:
        """First enabled SNAT rule of *dev* that matches this egress packet."""
        if not dev.nat_rules or not src_ip:
            return None
        for rule in dev.nat_rules:
            if not rule.enabled or rule.kind != "snat":
                continue
            if rule.interface and rule.interface != egress:
                continue
            if rule.match:
                net = parse_network(rule.match)
                if net is None:
                    continue
                try:
                    addr = ipaddress.IPv4Address(src_ip)
                except ValueError:
                    continue
                if addr not in net:
                    continue
            target = rule.translate_to.strip()
            if not target:
                iface = dev.iface(egress)
                target = iface.ip if iface is not None else ""
            if valid_ipv4(target):
                return str(ipaddress.IPv4Address(target))
        return None

    def _check_return(self, result: PathResult, src: Device, dst: Device, svc: Service) -> _Blocked | None:
        """Check that reply traffic can follow an allowed forward flow back to its source.

        A stateful firewall permits the reply of an established connection.  A
        stateless firewall or a router ACL must match the reply direction with an
        explicit allow rule, otherwise the forward flow is not usable.
        """
        reply_ctx = PolicyContext(
            src_zone=dst.zone,
            src_ip=result.dst_ip,
            dst_zone=src.zone,
            dst_ip=result.src_ip,
            service_name=svc.name,
            service_port=svc.port,
            service_protocol=svc.protocol,
        )
        for st in reversed(result.steps):
            if st.mechanism not in ("firewall", "acl"):
                continue
            dev = self.devices.get(st.device_id)
            if dev is None or not dev.has_policy():
                continue
            if dev.kind == "firewall" and dev.stateful:
                continue  # connection tracking allows the reply
            decision = evaluate_policy(dev, reply_ctx)
            if decision.allowed:
                continue
            why = f"denied by rule '{decision.rule_name}'" if decision.matched else "denied by default action"
            deny_step = PathStep(
                device_id=dev.id,
                device_name=dev.name,
                kind=dev.kind,
                ingress_iface=st.egress_iface,
                egress_iface=st.ingress_iface,
                mechanism="deny",
                rule_id=decision.rule.id if decision.rule else "",
                rule_name=decision.rule_name,
                logged=decision.logged,
                inspected=bool(dev.inspection and dev.kind == "firewall"),
                note=f"return traffic {why}",
            )
            reason = (
                f"{dev.name}: return traffic {why}. The firewall is stateless and has no reverse "
                "rule; enable stateful tracking or add a rule for the reply direction."
            )
            return _Blocked(
                dev.id,
                reason,
                decision.rule_name,
                tuple(result.steps) + (deny_step,),
                tuple(result.link_ids),
                result.dst_ip,
                return_blocked=True,
            )
        return None

    def _search(
        self, src: Device, dst: Device, svc: Service, dst_ip: str
    ) -> tuple[PathResult | None, _Blocked | None]:
        """Breadth-first search over packet states for one destination IP.

        Each state carries the current source address, the current destination
        address (both can change through NAT) and the address the source used
        before any translation.
        """
        src_zone = src.zone
        dst_zone = dst.zone
        best_blocked: _Blocked | None = None
        # (device, ingress iface, wire VLAN, src IP, dst IP, original src IP, trace, links)
        queue: deque[tuple[str, str, int | None, str, str, str, tuple[PathStep, ...], tuple[str, ...]]] = deque()
        visited: set[tuple[str, str, int | None, str, str]] = set()

        # Originate: send the packet out of every connected source interface.
        for e in self._adj.get(src.id, []):
            s_iface = src.iface(e.local_iface)
            if s_iface is None or not s_iface.enabled:
                continue
            if src.kind == "switch":
                if s_iface.mode == "access":
                    if s_iface.vlan is None:
                        continue
                    wire: int | None = None
                elif s_iface.mode == "trunk":
                    wire = s_iface.vlan
                else:
                    continue
                s_addr = ""
            elif src.kind in ("segment", "access_point"):
                wire = None
                s_addr = ""
            else:
                if s_iface.mode != "routed" or s_iface.network() is None:
                    continue
                wire = None
                s_addr = s_iface.ip
            step = PathStep(
                device_id=src.id,
                device_name=src.name,
                kind=src.kind,
                egress_iface=s_iface.name,
                mechanism="originate",
                vlan=wire,
                logged=bool(src.logging and src.kind == "firewall"),
                inspected=bool(src.inspection and src.kind == "firewall"),
            )
            key = (e.peer_id, e.peer_iface, wire, s_addr, dst_ip)
            if key in visited:
                continue
            visited.add(key)
            queue.append((e.peer_id, e.peer_iface, wire, s_addr, dst_ip, s_addr, (step,), (e.link_id,)))

        while queue:
            dev_id, ingress, wire_vlan, src_ip, cur_dst_ip, orig_src_ip, trace, links = queue.popleft()
            dev = self.devices.get(dev_id)
            if dev is None or len(trace) > MAX_HOPS:
                continue
            in_if = dev.iface(ingress)
            if in_if is None or not in_if.enabled:
                continue

            def block(reason: str, rule_name: str = "", extra_step: PathStep | None = None) -> None:
                nonlocal best_blocked
                tr = trace + ((extra_step,) if extra_step else ())
                cand = _Blocked(dev.id, reason, rule_name, tr, links, cur_dst_ip)
                if best_blocked is None or cand.depth > best_blocked.depth:
                    best_blocked = cand

            # ---------------- Layer 2: switch ----------------
            if dev.kind == "switch":
                if in_if.mode == "access":
                    if wire_vlan is not None:
                        block(f"Tagged frame arrived on access port {ingress}.")
                        continue
                    if in_if.vlan is None or not 1 <= in_if.vlan <= 4094:
                        block(f"Access port {ingress} has no valid VLAN.")
                        continue
                    vlan: int | None = in_if.vlan
                elif in_if.mode == "trunk":
                    if wire_vlan is None:
                        vlan = in_if.vlan
                        if vlan is None or not 1 <= vlan <= 4094:
                            block(f"Trunk port {ingress} has no valid native VLAN.")
                            continue
                    else:
                        if wire_vlan not in in_if.trunk_vlans:
                            block(f"VLAN {wire_vlan} is not allowed on trunk {ingress}.")
                            continue
                        vlan = wire_vlan
                else:
                    block(f"Port {ingress} is not a Layer 2 switch port.")
                    continue
                monitored = self.monitored_at(dev.id, vlan)
                forwarded = False
                for out_if in dev.interfaces:
                    if out_if.name == ingress or not out_if.enabled:
                        continue
                    e2 = self._adj_by_iface.get((dev.id, out_if.name))
                    if e2 is None:
                        continue
                    if out_if.mode == "access":
                        if out_if.vlan != vlan:
                            continue
                        wire_out: int | None = None
                    elif out_if.mode == "trunk":
                        allowed = set(out_if.trunk_vlans)
                        if out_if.vlan is not None:
                            allowed.add(out_if.vlan)
                        if vlan not in allowed:
                            continue
                        wire_out = None if vlan == out_if.vlan else vlan
                    else:
                        continue
                    forwarded = True
                    step = PathStep(
                        device_id=dev.id,
                        device_name=dev.name,
                        kind=dev.kind,
                        ingress_iface=ingress,
                        egress_iface=out_if.name,
                        mechanism="l2",
                        vlan=vlan,
                        monitored=monitored,
                        note=f"VLAN {vlan}",
                    )
                    key = (e2.peer_id, e2.peer_iface, wire_out, src_ip, cur_dst_ip)
                    if key in visited:
                        continue
                    visited.add(key)
                    queue.append((e2.peer_id, e2.peer_iface, wire_out, src_ip, cur_dst_ip, orig_src_ip,
                                  trace + (step,), links + (e2.link_id,)))
                if not forwarded:
                    block(f"No outgoing port carries VLAN {vlan}.")
                continue

            # ---------------- Layer 2: unmanaged segment / access point ----------------
            if dev.kind in ("segment", "access_point"):
                monitored = self.monitored_at(dev.id, None)
                for out_if in dev.interfaces:
                    if out_if.name == ingress or not out_if.enabled:
                        continue
                    e2 = self._adj_by_iface.get((dev.id, out_if.name))
                    if e2 is None:
                        continue
                    step = PathStep(
                        device_id=dev.id,
                        device_name=dev.name,
                        kind=dev.kind,
                        ingress_iface=ingress,
                        egress_iface=out_if.name,
                        mechanism="l2",
                        vlan=wire_vlan,
                        monitored=monitored,
                        note="unmanaged segment" if dev.kind == "segment" else "wireless segment",
                    )
                    key = (e2.peer_id, e2.peer_iface, wire_vlan, src_ip, cur_dst_ip)
                    if key in visited:
                        continue
                    visited.add(key)
                    queue.append((e2.peer_id, e2.peer_iface, wire_vlan, src_ip, cur_dst_ip, orig_src_ip,
                                  trace + (step,), links + (e2.link_id,)))
                continue

            # ---------------- Layer 3 ----------------
            if dev.kind == "ids":
                block(f"{dev.name} is a passive sensor and does not forward traffic.")
                continue
            if wire_vlan is not None:
                block(f"Tagged frame (VLAN {wire_vlan}) arrived at routed interface {ingress}.")
                continue
            if in_if.mode != "routed" or in_if.network() is None:
                block(f"Interface {ingress} on {dev.name} has no usable IP address.")
                continue

            # Destination NAT (a published address to an internal host) happens before policy.
            dnat_from = dnat_to = ""
            if dev.kind in ROUTING_KINDS:
                translated = self._dnat_target(dev, ingress, cur_dst_ip)
                if translated and translated != cur_dst_ip:
                    dnat_from, dnat_to = cur_dst_ip, translated
                    cur_dst_ip = translated

            is_policy = dev.has_policy()
            decision: PolicyDecision | None = None
            if is_policy:
                ctx = PolicyContext(
                    src_zone=src_zone,
                    src_ip=src_ip,
                    dst_zone=dst_zone,
                    dst_ip=cur_dst_ip,
                    service_name=svc.name,
                    service_port=svc.port,
                    service_protocol=svc.protocol,
                )
                decision = evaluate_policy(dev, ctx)
                if not decision.allowed:
                    why = (
                        f"Denied by rule '{decision.rule_name}'"
                        if decision.matched
                        else "Denied by default action"
                    )
                    deny_step = PathStep(
                        device_id=dev.id,
                        device_name=dev.name,
                        kind=dev.kind,
                        ingress_iface=ingress,
                        mechanism="deny",
                        rule_id=decision.rule.id if decision.rule else "",
                        rule_name=decision.rule_name,
                        logged=decision.logged,
                        inspected=bool(dev.inspection and dev.kind == "firewall"),
                        note=why,
                    )
                    block(f"{dev.name}: {why}.", decision.rule_name, deny_step)
                    continue
            inspected = bool(is_policy and dev.kind == "firewall" and dev.inspection)
            logged = bool(decision.logged) if decision is not None else False
            rule_id = decision.rule.id if decision and decision.rule else ""
            rule_name = decision.rule_name if decision and decision.matched else ""

            # Deliver to this device.
            if dev.id == dst.id and ipaddress.IPv4Address(cur_dst_ip) in in_if.network():
                note = ""
                if decision is not None and not decision.matched:
                    note = "Allowed by default action"
                step = PathStep(
                    device_id=dev.id,
                    device_name=dev.name,
                    kind=dev.kind,
                    ingress_iface=ingress,
                    mechanism="deliver",
                    rule_id=rule_id,
                    rule_name=rule_name,
                    inspected=inspected,
                    logged=logged,
                    note=note,
                    dnat_from=dnat_from,
                    dnat_to=dnat_to,
                )
                result = self._result(
                    True, src, dst, svc, cur_dst_ip, trace + (step,), links, src_ip=orig_src_ip
                )
                failure = self._check_return(result, src, dst, svc)
                if failure is not None:
                    return None, failure
                return result, best_blocked

            if dev.kind not in ROUTING_KINDS:
                block(f"{dev.name} ({dev.kind_label}) is an endpoint and does not forward traffic.")
                continue

            route = self._route(dev, cur_dst_ip, ingress)
            if route is None:
                block(f"{dev.name} has no route to {cur_dst_ip}.")
                continue
            out_if, route_note = route
            e2 = self._adj_by_iface.get((dev.id, out_if.name))
            if e2 is None:
                block(f"Egress interface {out_if.name} on {dev.name} is not connected.")
                continue
            # Source NAT on egress (after routing).
            snat_from = snat_to = ""
            if dev.kind in ROUTING_KINDS:
                translated = self._snat_target(dev, out_if.name, src_ip)
                if translated and translated != src_ip:
                    snat_from, snat_to = src_ip, translated
                    src_ip = translated
            if dev.kind == "firewall":
                mech = "firewall"
                if decision is not None and decision.matched:
                    note = f"rule '{rule_name}' · {route_note}"
                else:
                    note = f"default allow · {route_note}"
            elif dev.rules:
                mech = "acl"
                note = f"ACL '{rule_name}' · {route_note}" if (decision and decision.matched) else f"ACL default allow · {route_note}"
            else:
                mech = "route"
                note = route_note
            step = PathStep(
                device_id=dev.id,
                device_name=dev.name,
                kind=dev.kind,
                ingress_iface=ingress,
                egress_iface=out_if.name,
                mechanism=mech,
                rule_id=rule_id,
                rule_name=rule_name,
                inspected=inspected,
                logged=logged,
                note=note,
                dnat_from=dnat_from,
                dnat_to=dnat_to,
                snat_from=snat_from,
                snat_to=snat_to,
            )
            key = (e2.peer_id, e2.peer_iface, None, src_ip, cur_dst_ip)
            if key in visited:
                continue
            visited.add(key)
            queue.append((e2.peer_id, e2.peer_iface, None, src_ip, cur_dst_ip, orig_src_ip,
                          trace + (step,), links + (e2.link_id,)))

        return None, best_blocked
