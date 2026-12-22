"""Domain model for NETFORGE projects.

Everything in the project is plain Python data that serialises to JSON.
The model is deliberately explicit: every finding that NETFORGE reports is
derived from fields stored here, never from hidden assumptions.
"""
from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

APP_NAME = "NETFORGE"
APP_VERSION = "0.1.0"
SCHEMA_VERSION = 1

#: A device in a zone whose trust value is at or below this threshold is
#: treated as an untrusted entry point (for example the Internet anchor).
UNTRUSTED_TRUST_MAX = 10
#: A zone at or above this trust value is treated as high-trust.
HIGH_TRUST_MIN = 70

ANY_SERVICE = "any"

# ---------------------------------------------------------------------------
# Catalogues
# ---------------------------------------------------------------------------

DEVICE_KINDS: dict[str, dict[str, str]] = {
    "router": {
        "label": "Router",
        "prefix": "RTR",
        "glyph": "router",
        "summary": "Routes packets between IP networks. Optional ACL rules.",
        "layer": "l3",
    },
    "switch": {
        "label": "Switch",
        "prefix": "SW",
        "glyph": "switch",
        "summary": "Forwards frames inside VLANs (access and trunk ports).",
        "layer": "l2",
    },
    "firewall": {
        "label": "Firewall",
        "prefix": "FW",
        "glyph": "firewall",
        "summary": "Filters traffic with an ordered rule set and optional inspection.",
        "layer": "l3",
    },
    "server": {
        "label": "Server",
        "prefix": "SRV",
        "glyph": "server",
        "summary": "Hosts network services (web, database, file, ...).",
        "layer": "l3",
    },
    "workstation": {
        "label": "Workstation",
        "prefix": "WS",
        "glyph": "workstation",
        "summary": "End-user endpoint. Typical foothold in lateral-movement scenarios.",
        "layer": "l3",
    },
    "access_point": {
        "label": "Access Point",
        "prefix": "AP",
        "glyph": "ap",
        "summary": "Bridges wireless clients into one Layer 2 segment.",
        "layer": "l2",
    },
    "ids": {
        "label": "IDS Sensor",
        "prefix": "IDS",
        "glyph": "ids",
        "summary": "Passive sensor that monitors one Layer 2 segment (SPAN port).",
        "layer": "sensor",
    },
    "segment": {
        "label": "Virtual Segment",
        "prefix": "SEG",
        "glyph": "segment",
        "summary": "Unmanaged Layer 2 broadcast segment (hub). Forwards everything.",
        "layer": "l2",
    },
}

L2_KINDS = {"switch", "access_point", "segment"}
ROUTING_KINDS = {"router", "firewall"}
HOST_KINDS = {"server", "workstation"}
POLICY_KINDS = {"firewall", "router"}

CRITICALITY_LEVELS: dict[str, tuple[str, int]] = {
    "low": ("Low", 0),
    "normal": ("Normal", 0),
    "high": ("High", 1),
    "critical": ("Critical", 2),
}

#: Service catalogue.  ``risk`` is the base exposure risk of the protocol when
#: it is reachable from an untrusted network.  ``cleartext`` marks protocols
#: that do not protect confidentiality on the wire.
SERVICE_CATALOG: dict[str, dict[str, Any]] = {
    "https": {"label": "HTTPS", "port": 443, "protocol": "tcp", "risk": 30, "cleartext": False},
    "http": {"label": "HTTP", "port": 80, "protocol": "tcp", "risk": 42, "cleartext": True},
    "dns": {"label": "DNS", "port": 53, "protocol": "udp", "risk": 32, "cleartext": True},
    "smtp": {"label": "SMTP", "port": 25, "protocol": "tcp", "risk": 34, "cleartext": True},
    "ssh": {"label": "SSH", "port": 22, "protocol": "tcp", "risk": 46, "cleartext": False},
    "ftp": {"label": "FTP", "port": 21, "protocol": "tcp", "risk": 52, "cleartext": True},
    "telnet": {"label": "Telnet", "port": 23, "protocol": "tcp", "risk": 58, "cleartext": True},
    "smb": {"label": "SMB", "port": 445, "protocol": "tcp", "risk": 54, "cleartext": False},
    "rdp": {"label": "RDP", "port": 3389, "protocol": "tcp", "risk": 54, "cleartext": False},
    "sql": {"label": "SQL", "port": 1433, "protocol": "tcp", "risk": 50, "cleartext": False},
    "ldap": {"label": "LDAP", "port": 389, "protocol": "tcp", "risk": 42, "cleartext": True},
    "snmp": {"label": "SNMP", "port": 161, "protocol": "udp", "risk": 46, "cleartext": True},
    "vnc": {"label": "VNC", "port": 5900, "protocol": "tcp", "risk": 50, "cleartext": False},
}

DEFAULT_SERVICE = {"label": "Custom", "port": 8080, "protocol": "tcp", "risk": 40, "cleartext": False}

#: Services used for management-plane scenarios and over-permission checks.
MANAGEMENT_SERVICES = {"ssh", "rdp", "telnet", "snmp", "vnc"}
#: Remote-execution / file-sharing services used by the ransomware scenario.
REMOTE_SERVICES = {"smb", "rdp"}
#: Services that a compromised server can use to send data out of the network.
EGRESS_SERVICES = {"https", "http", "dns", "smtp", "ssh", "ftp"}

PROTOCOLS = ("tcp", "udp", "any")
AUTH_LEVELS = {"strong": "Strong", "weak": "Weak", "none": "None"}

ZONE_TRUST_PRESETS: list[tuple[str, int, str]] = [
    ("Untrusted", 0, "#7A4A46"),
    ("Guest", 20, "#5C5566"),
    ("DMZ", 30, "#8A6E38"),
    ("Partner", 40, "#4B6A6A"),
    ("Internal", 60, "#4E6472"),
    ("Servers", 70, "#4A6258"),
    ("Management", 90, "#6A6240"),
    ("Restricted", 100, "#6A4A52"),
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def parse_network(text: str) -> ipaddress.IPv4Network | None:
    """Parse an IPv4 network.  Host bits are accepted (strict=False)."""
    try:
        return ipaddress.IPv4Network(str(text).strip(), strict=False)
    except (ValueError, TypeError):
        return None


def valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(str(text).strip())
        return True
    except (ValueError, TypeError):
        return False


def parse_vlan_list(text: str) -> list[int]:
    """Parse a VLAN list such as ``10, 20, 30-32``.

    Raises ``ValueError`` when the text is malformed or a VLAN is outside
    1..4094.
    """
    result: list[int] = []
    for chunk in str(text).replace(";", ",").split(","):
        part = chunk.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
            if lo > hi:
                raise ValueError(f"VLAN range '{part}' is reversed")
            values = range(lo, hi + 1)
        else:
            values = [int(part)]
        for v in values:
            if not 1 <= v <= 4094:
                raise ValueError(f"VLAN {v} is outside 1..4094")
            if v not in result:
                result.append(v)
    return result


def format_vlan_list(vlans: list[int]) -> str:
    return ", ".join(str(v) for v in vlans)


def zone_color_for_trust(trust: int) -> str:
    if trust <= 10:
        return "#7A4A46"
    if trust < 35:
        return "#8A6E38"
    if trust < 55:
        return "#4B6A6A"
    if trust < 75:
        return "#4E6472"
    return "#5E6B52"


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------


def _d(value: Any) -> Any:
    """Convert dataclasses / lists to plain JSON-compatible data."""
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, (list, tuple)):
        return [_d(v) for v in value]
    if isinstance(value, dict):
        return {k: _d(v) for k, v in value.items()}
    return value


def _list_of(data: Any, key: str) -> list[Any]:
    raw = data.get(key, []) if isinstance(data, dict) else []
    return list(raw) if isinstance(raw, list) else []


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return []


def _int_list(value: Any) -> list[int]:
    out: list[int] = []
    if isinstance(value, (list, tuple)):
        for v in value:
            try:
                iv = int(v)
            except (TypeError, ValueError):
                continue
            if iv not in out:
                out.append(iv)
    return out


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


@dataclass
class Zone:
    id: str
    name: str
    trust: int = 50
    color: str = "#6C6C70"
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "trust": self.trust,
            "color": self.color,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Zone":
        return cls(
            id=str(data.get("id") or new_id("zone")),
            name=str(data.get("name") or "Zone"),
            trust=int(data.get("trust", 50)),
            color=str(data.get("color") or "#6C6C70"),
            description=str(data.get("description") or ""),
        )


@dataclass
class VLAN:
    id: str = field(default_factory=lambda: new_id("vlan"))
    vid: int = 1
    name: str = "Default"
    cidr: str = ""
    zone: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "vid": self.vid,
            "name": self.name,
            "cidr": self.cidr,
            "zone": self.zone,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VLAN":
        return cls(
            id=str(data.get("id") or new_id("vlan")),
            vid=int(data.get("vid", 1)),
            name=str(data.get("name") or "VLAN"),
            cidr=str(data.get("cidr") or ""),
            zone=str(data.get("zone") or ""),
            description=str(data.get("description") or ""),
        )


@dataclass
class Interface:
    """A device network interface.

    Modes:
      * ``routed`` — Layer 3 interface with an IP address (hosts, routers, firewalls).
      * ``access`` — switch port in a single VLAN (``vlan``).
      * ``trunk``  — switch port carrying ``trunk_vlans`` plus native ``vlan``.
    """

    name: str
    ip: str = ""
    prefix: int = 24
    mode: str = "routed"
    vlan: int | None = None
    trunk_vlans: list[int] = field(default_factory=list)
    enabled: bool = True
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ip": self.ip,
            "prefix": self.prefix,
            "mode": self.mode,
            "vlan": self.vlan,
            "trunk_vlans": list(self.trunk_vlans),
            "enabled": self.enabled,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Interface":
        vlan_raw = data.get("vlan")
        vlan: int | None
        try:
            vlan = int(vlan_raw) if vlan_raw not in (None, "") else None
        except (TypeError, ValueError):
            vlan = None
        try:
            prefix = int(data.get("prefix", 24))
        except (TypeError, ValueError):
            prefix = 24
        return cls(
            name=str(data.get("name") or "eth0"),
            ip=str(data.get("ip") or ""),
            prefix=prefix,
            mode=str(data.get("mode") or "routed"),
            vlan=vlan,
            trunk_vlans=_int_list(data.get("trunk_vlans")),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description") or ""),
        )

    # -- derived -----------------------------------------------------------

    def cidr(self) -> str:
        return f"{self.ip}/{self.prefix}" if self.ip else ""

    def network(self) -> ipaddress.IPv4Network | None:
        if not self.ip:
            return None
        try:
            return ipaddress.IPv4Network(f"{self.ip}/{self.prefix}", strict=False)
        except ValueError:
            return None

    def ip_obj(self) -> ipaddress.IPv4Address | None:
        if not self.ip:
            return None
        try:
            return ipaddress.IPv4Address(self.ip)
        except ValueError:
            return None

    def allowed_vlans(self) -> set[int]:
        """VLANs a switch port can carry (empty for routed ports)."""
        if self.mode == "access":
            return {self.vlan} if isinstance(self.vlan, int) and 1 <= self.vlan <= 4094 else set()
        if self.mode == "trunk":
            allowed = {v for v in self.trunk_vlans if 1 <= v <= 4094}
            if isinstance(self.vlan, int) and 1 <= self.vlan <= 4094:
                allowed.add(self.vlan)
            return allowed
        return set()


@dataclass
class Service:
    """A network service hosted by a device."""

    id: str = field(default_factory=lambda: new_id("svc"))
    name: str = "https"
    port: int = 443
    protocol: str = "tcp"
    exposure: str = "internal"  # internal | public
    encrypted: bool = True
    auth: str = "strong"  # strong | weak | none
    bound_to: str = ""  # interface name, "" = any enabled routed interface
    enabled: bool = True
    description: str = ""

    @property
    def in_catalog(self) -> bool:
        return self.name in SERVICE_CATALOG

    @property
    def label(self) -> str:
        info = SERVICE_CATALOG.get(self.name)
        return info["label"] if info else self.name.upper()

    @property
    def cleartext(self) -> bool:
        info = SERVICE_CATALOG.get(self.name)
        if info is not None and info["cleartext"]:
            return True
        return not self.encrypted

    @property
    def risk_weight(self) -> int:
        info = SERVICE_CATALOG.get(self.name)
        return int(info["risk"]) if info else int(DEFAULT_SERVICE["risk"])

    def endpoint(self) -> str:
        return f"{self.label}/{self.port}"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "port": self.port,
            "protocol": self.protocol,
            "exposure": self.exposure,
            "encrypted": self.encrypted,
            "auth": self.auth,
            "bound_to": self.bound_to,
            "enabled": self.enabled,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Service":
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        return cls(
            id=str(data.get("id") or new_id("svc")),
            name=str(data.get("name") or "https"),
            port=port,
            protocol=str(data.get("protocol") or "tcp"),
            exposure=str(data.get("exposure") or "internal"),
            encrypted=bool(data.get("encrypted", True)),
            auth=str(data.get("auth") or "strong"),
            bound_to=str(data.get("bound_to") or ""),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description") or ""),
        )


@dataclass
class FirewallRule:
    """One ordered policy rule.  Empty match lists mean "any"."""

    id: str = field(default_factory=lambda: new_id("rule"))
    name: str = "New rule"
    action: str = "allow"  # allow | deny
    src_zones: list[str] = field(default_factory=list)
    src_cidrs: list[str] = field(default_factory=list)
    dst_zones: list[str] = field(default_factory=list)
    dst_cidrs: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    protocol: str = "any"
    logging: bool = True
    enabled: bool = True
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "action": self.action,
            "src_zones": list(self.src_zones),
            "src_cidrs": list(self.src_cidrs),
            "dst_zones": list(self.dst_zones),
            "dst_cidrs": list(self.dst_cidrs),
            "services": list(self.services),
            "protocol": self.protocol,
            "logging": self.logging,
            "enabled": self.enabled,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FirewallRule":
        return cls(
            id=str(data.get("id") or new_id("rule")),
            name=str(data.get("name") or "Rule"),
            action=str(data.get("action") or "allow"),
            src_zones=_str_list(data.get("src_zones")),
            src_cidrs=_str_list(data.get("src_cidrs")),
            dst_zones=_str_list(data.get("dst_zones")),
            dst_cidrs=_str_list(data.get("dst_cidrs")),
            services=_str_list(data.get("services")),
            protocol=str(data.get("protocol") or "any"),
            logging=bool(data.get("logging", True)),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description") or ""),
        )


@dataclass
class NatRule:
    """Address translation rule on a firewall or router.

    ``dnat`` rewrites the destination address (a published public address to an
    internal host) on ingress, before the policy lookup.  ``snat`` rewrites the
    source address on egress; an empty ``translate_to`` uses the egress
    interface address.  An empty ``match`` on ``snat`` matches any source, and an
    empty ``interface`` matches any interface of the device.
    """

    id: str = field(default_factory=lambda: new_id("nat"))
    name: str = "New NAT rule"
    kind: str = "dnat"  # dnat | snat
    match: str = ""  # dnat: one published IPv4 address; snat: inside source CIDR ("" = any)
    translate_to: str = ""  # dnat: internal destination IP; snat: translated source IP ("" = egress IP)
    interface: str = ""  # dnat: ingress interface; snat: egress interface ("" = any)
    enabled: bool = True
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "match": self.match,
            "translate_to": self.translate_to,
            "interface": self.interface,
            "enabled": self.enabled,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "NatRule":
        kind = str(data.get("kind") or "dnat").lower()
        if kind not in ("dnat", "snat"):
            kind = "dnat"
        return cls(
            id=str(data.get("id") or new_id("nat")),
            name=str(data.get("name") or "NAT rule"),
            kind=kind,
            match=str(data.get("match") or ""),
            translate_to=str(data.get("translate_to") or ""),
            interface=str(data.get("interface") or ""),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description") or ""),
        )


@dataclass
class StaticRoute:
    destination: str = ""
    interface: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "destination": self.destination,
            "interface": self.interface,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "StaticRoute":
        return cls(
            destination=str(data.get("destination") or ""),
            interface=str(data.get("interface") or ""),
            description=str(data.get("description") or ""),
        )


@dataclass
class Device:
    id: str = field(default_factory=lambda: new_id("dev"))
    name: str = "Device"
    kind: str = "server"
    zone: str = ""
    x: float = 0.0
    y: float = 0.0
    interfaces: list[Interface] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    rules: list[FirewallRule] = field(default_factory=list)
    routes: list[StaticRoute] = field(default_factory=list)
    nat_rules: list[NatRule] = field(default_factory=list)
    default_action: str = "deny"  # firewall / router ACL default
    logging: bool = True
    inspection: bool = False
    stateful: bool = True  # firewall: allow return traffic for established flows
    criticality: str = "normal"  # low | normal | high | critical
    notes: str = ""
    props: dict[str, Any] = field(default_factory=dict)

    # -- lookups -----------------------------------------------------------

    def iface(self, name: str) -> Interface | None:
        for i in self.interfaces:
            if i.name == name:
                return i
        return None

    def routed_interfaces(self) -> list[Interface]:
        return [i for i in self.interfaces if i.enabled and i.mode == "routed" and i.network() is not None]

    def enabled_services(self) -> list[Service]:
        return [s for s in self.services if s.enabled]

    def rule(self, rule_id: str) -> FirewallRule | None:
        for r in self.rules:
            if r.id == rule_id:
                return r
        return None

    def has_policy(self) -> bool:
        """True when this device filters transit traffic."""
        if self.kind == "firewall":
            return True
        return self.kind == "router" and len(self.rules) > 0

    @property
    def kind_label(self) -> str:
        return DEVICE_KINDS.get(self.kind, {}).get("label", self.kind.title())

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "zone": self.zone,
            "x": float(self.x),  # always float so snapshots round-trip to the same JSON
            "y": float(self.y),
            "interfaces": _d(self.interfaces),
            "services": _d(self.services),
            "rules": _d(self.rules),
            "routes": _d(self.routes),
            "nat_rules": _d(self.nat_rules),
            "default_action": self.default_action,
            "logging": self.logging,
            "inspection": self.inspection,
            "stateful": self.stateful,
            "criticality": self.criticality,
            "notes": self.notes,
            "props": dict(self.props),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Device":
        kind = str(data.get("kind") or "server")
        if kind not in DEVICE_KINDS:
            kind = "server"
        dev = cls(
            id=str(data.get("id") or new_id("dev")),
            name=str(data.get("name") or "Device"),
            kind=kind,
            zone=str(data.get("zone") or ""),
            x=float(data.get("x", 0.0)),
            y=float(data.get("y", 0.0)),
            interfaces=[Interface.from_dict(i) for i in _list_of(data, "interfaces") if isinstance(i, dict)],
            services=[Service.from_dict(s) for s in _list_of(data, "services") if isinstance(s, dict)],
            rules=[FirewallRule.from_dict(r) for r in _list_of(data, "rules") if isinstance(r, dict)],
            routes=[StaticRoute.from_dict(r) for r in _list_of(data, "routes") if isinstance(r, dict)],
            nat_rules=[NatRule.from_dict(r) for r in _list_of(data, "nat_rules") if isinstance(r, dict)],
            default_action=str(data.get("default_action") or "deny"),
            logging=bool(data.get("logging", True)),
            inspection=bool(data.get("inspection", False)),
            stateful=bool(data.get("stateful", True)),
            criticality=str(data.get("criticality") or "normal"),
            notes=str(data.get("notes") or ""),
            props=dict(data.get("props") or {}),
        )
        return dev


@dataclass
class Link:
    id: str = field(default_factory=lambda: new_id("lnk"))
    a_device: str = ""
    a_iface: str = ""
    b_device: str = ""
    b_iface: str = ""
    label: str = ""
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "a_device": self.a_device,
            "a_iface": self.a_iface,
            "b_device": self.b_device,
            "b_iface": self.b_iface,
            "label": self.label,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Link":
        return cls(
            id=str(data.get("id") or new_id("lnk")),
            a_device=str(data.get("a_device") or ""),
            a_iface=str(data.get("a_iface") or ""),
            b_device=str(data.get("b_device") or ""),
            b_iface=str(data.get("b_iface") or ""),
            label=str(data.get("label") or ""),
            enabled=bool(data.get("enabled", True)),
        )


@dataclass
class Requirement:
    """An intended, legitimate connectivity flow to protect in what-if analysis."""

    id: str = field(default_factory=lambda: new_id("req"))
    name: str = ""
    source: str = ""  # device id
    destination: str = ""  # device id
    service: str = ANY_SERVICE  # catalogue key or "any"
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "source": self.source,
            "destination": self.destination,
            "service": self.service,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Requirement":
        return cls(
            id=str(data.get("id") or new_id("req")),
            name=str(data.get("name") or ""),
            source=str(data.get("source") or ""),
            destination=str(data.get("destination") or ""),
            service=str(data.get("service") or ANY_SERVICE),
            description=str(data.get("description") or ""),
        )


@dataclass
class Project:
    id: str = field(default_factory=lambda: new_id("prj"))
    name: str = "Untitled Network"
    description: str = ""
    devices: list[Device] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    zones: list[Zone] = field(default_factory=list)
    vlans: list[VLAN] = field(default_factory=list)
    requirements: list[Requirement] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    schema_version: int = SCHEMA_VERSION

    # -- lookups -----------------------------------------------------------

    def device(self, device_id: str) -> Device | None:
        for d in self.devices:
            if d.id == device_id:
                return d
        return None

    def device_by_name(self, name: str) -> Device | None:
        key = name.strip().lower()
        for d in self.devices:
            if d.name.lower() == key:
                return d
        return None

    def zone(self, zone_id: str) -> Zone | None:
        for z in self.zones:
            if z.id == zone_id:
                return z
        return None

    def zone_name(self, zone_id: str) -> str:
        z = self.zone(zone_id)
        return z.name if z else (zone_id or "No zone")

    def zone_trust(self, zone_id: str) -> int:
        z = self.zone(zone_id)
        return z.trust if z else 50

    def link(self, link_id: str) -> Link | None:
        for ln in self.links:
            if ln.id == link_id:
                return ln
        return None

    def links_for(self, device_id: str) -> list[Link]:
        return [ln for ln in self.links if ln.a_device == device_id or ln.b_device == device_id]

    def links_on_iface(self, device_id: str, iface_name: str) -> list[Link]:
        out = []
        for ln in self.links:
            if (ln.a_device == device_id and ln.a_iface == iface_name) or (
                ln.b_device == device_id and ln.b_iface == iface_name
            ):
                out.append(ln)
        return out

    def zone_devices(self, zone_id: str) -> list[Device]:
        return [d for d in self.devices if d.zone == zone_id]

    def untrusted_devices(self) -> list[Device]:
        return [d for d in self.devices if self.zone_trust(d.zone) <= UNTRUSTED_TRUST_MAX]

    def interfaces_in_zone(self, zone_id: str) -> list[tuple[Device, Interface]]:
        out: list[tuple[Device, Interface]] = []
        for d in self.devices:
            if d.zone != zone_id:
                continue
            for i in d.routed_interfaces():
                out.append((d, i))
        return out

    # -- mutation ----------------------------------------------------------

    def add_device(self, device: Device) -> Device:
        self.devices.append(device)
        return device

    def remove_device(self, device_id: str) -> bool:
        target = self.device(device_id)
        if target is None:
            return False
        self.devices = [d for d in self.devices if d.id != device_id]
        self.links = [ln for ln in self.links if ln.a_device != device_id and ln.b_device != device_id]
        self.requirements = [
            r for r in self.requirements if r.source != device_id and r.destination != device_id
        ]
        return True

    def add_link(self, link: Link) -> Link:
        self.links.append(link)
        return link

    def remove_link(self, link_id: str) -> bool:
        before = len(self.links)
        self.links = [ln for ln in self.links if ln.id != link_id]
        return len(self.links) != before

    def next_device_name(self, kind: str) -> str:
        prefix = DEVICE_KINDS.get(kind, {}).get("prefix", "DEV")
        used = {d.name.lower() for d in self.devices}
        n = 1
        while True:
            candidate = f"{prefix}-{n:02d}"
            if candidate.lower() not in used:
                return candidate
            n += 1

    def next_iface_name(self, device: Device) -> str:
        if device.kind == "switch":
            used = {i.name for i in device.interfaces}
            n = len(device.interfaces) + 1
            while f"ge-0/0/{n}" in used:
                n += 1
            return f"ge-0/0/{n}"
        if device.kind in ("segment", "access_point"):
            used = {i.name for i in device.interfaces}
            n = len(device.interfaces) + 1
            while f"port{n}" in used:
                n += 1
            return f"port{n}"
        used = {i.name for i in device.interfaces}
        n = len(device.interfaces)
        while f"eth{n}" in used:
            n += 1
        return f"eth{n}"

    def has_free_interface(self, device_id: str) -> bool:
        dev = self.device(device_id)
        if dev is None:
            return False
        return any(not self.links_on_iface(device_id, i.name) for i in dev.interfaces)

    def touch(self) -> None:
        self.updated_at = now_iso()

    def clone(self) -> "Project":
        return Project.from_dict(self.to_dict())

    # -- derived views -----------------------------------------------------

    def derived_subnets(self) -> list[dict[str, Any]]:
        """Subnets from explicitly defined VLANs and from routed interfaces."""
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        for v in self.vlans:
            net = parse_network(v.cidr) if v.cidr else None
            if net is None:
                continue
            key = f"{net}|{v.vid}"
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "cidr": str(net),
                    "vlan": v.vid,
                    "name": v.name,
                    "zone": self.zone_name(v.zone) if v.zone else "Unassigned",
                    "devices": [],
                }
            )
        by_cidr: dict[str, dict[str, Any]] = {}
        for row in rows:
            by_cidr[row["cidr"]] = row
        for dev in self.devices:
            for iface in dev.routed_interfaces():
                net = iface.network()
                if net is None:
                    continue
                cidr = str(net)
                row = by_cidr.get(cidr)
                if row is None:
                    row = {
                        "cidr": cidr,
                        "vlan": None,
                        "name": "",
                        "zone": self.zone_name(dev.zone),
                        "devices": [],
                    }
                    by_cidr[cidr] = row
                    rows.append(row)
                if dev.name not in row["devices"]:
                    row["devices"].append(dev.name)
        return rows

    # -- validation --------------------------------------------------------

    def validate(self) -> list[str]:
        """Return human-readable problems.  An empty list means valid."""
        problems: list[str] = []
        zone_ids = {z.id for z in self.zones}
        dev_ids = {d.id for d in self.devices}

        if not self.name.strip():
            problems.append("Project name must not be empty.")

        # Zones
        seen_zone_names: set[str] = set()
        for z in self.zones:
            if not z.name.strip():
                problems.append(f"Zone '{z.id}' has no name.")
            low = z.name.strip().lower()
            if low in seen_zone_names:
                problems.append(f"Zone name '{z.name}' is used more than once.")
            seen_zone_names.add(low)
            if not 0 <= z.trust <= 100:
                problems.append(f"Zone '{z.name}': trust must be between 0 and 100.")

        # VLAN records
        seen_vids: set[int] = set()
        for v in self.vlans:
            if not 1 <= v.vid <= 4094:
                problems.append(f"VLAN record '{v.name}': VLAN ID must be 1..4094.")
            if v.vid in seen_vids:
                problems.append(f"VLAN ID {v.vid} is defined more than once.")
            seen_vids.add(v.vid)
            if v.cidr and parse_network(v.cidr) is None:
                problems.append(f"VLAN {v.vid} '{v.name}': '{v.cidr}' is not a valid IPv4 network.")
            if v.zone and v.zone not in zone_ids:
                problems.append(f"VLAN {v.vid} '{v.name}' references an unknown zone.")

        # Devices
        seen_dev_names: set[str] = set()
        for dev in self.devices:
            label = dev.name or dev.id
            if not dev.name.strip():
                problems.append(f"Device '{dev.id}' has no name.")
            low = dev.name.strip().lower()
            if low in seen_dev_names:
                problems.append(f"Device name '{dev.name}' is used more than once.")
            seen_dev_names.add(low)
            if dev.kind not in DEVICE_KINDS:
                problems.append(f"Device '{label}' has unknown kind '{dev.kind}'.")
            if dev.zone and dev.zone not in zone_ids:
                problems.append(f"Device '{label}' references an unknown zone.")
            if dev.default_action not in ("allow", "deny"):
                problems.append(f"Device '{label}': default action must be allow or deny.")
            if dev.criticality not in CRITICALITY_LEVELS:
                problems.append(f"Device '{label}': unknown criticality '{dev.criticality}'.")

            seen_ifnames: set[str] = set()
            for iface in dev.interfaces:
                if not iface.name.strip():
                    problems.append(f"Device '{label}' has an interface with an empty name.")
                if iface.name in seen_ifnames:
                    problems.append(f"Device '{label}': interface name '{iface.name}' is used more than once.")
                seen_ifnames.add(iface.name)
                ilabel = f"{label}:{iface.name}"
                if iface.mode not in ("routed", "access", "trunk"):
                    problems.append(f"Interface {ilabel} has unknown mode '{iface.mode}'.")
                if dev.kind == "switch":
                    if iface.mode == "access":
                        if iface.vlan is None or not 1 <= iface.vlan <= 4094:
                            problems.append(f"Interface {ilabel}: access port needs a VLAN between 1 and 4094.")
                    elif iface.mode == "trunk":
                        if not iface.trunk_vlans:
                            problems.append(f"Interface {ilabel}: trunk port needs at least one allowed VLAN.")
                        for v in iface.trunk_vlans:
                            if not 1 <= v <= 4094:
                                problems.append(f"Interface {ilabel}: VLAN {v} is outside 1..4094.")
                        if iface.vlan is not None and not 1 <= iface.vlan <= 4094:
                            problems.append(f"Interface {ilabel}: native VLAN {iface.vlan} is outside 1..4094.")
                elif iface.mode == "routed":
                    if not iface.ip:
                        problems.append(f"Interface {ilabel} has no IP address.")
                    elif not valid_ipv4(iface.ip):
                        problems.append(f"Interface {ilabel}: '{iface.ip}' is not a valid IPv4 address.")
                    elif not 0 <= iface.prefix <= 32:
                        problems.append(f"Interface {ilabel}: prefix /{iface.prefix} must be 0..32.")
            if dev.kind == "ids":
                # IDS sensors do not need routed interfaces.
                pass

            seen_svcs: set[str] = set()
            for svc in dev.services:
                slabel = f"{label}:{svc.name}/{svc.port}"
                if svc.name not in SERVICE_CATALOG:
                    problems.append(f"Service {slabel} uses a type that is not in the catalogue.")
                if not 1 <= int(svc.port) <= 65535:
                    problems.append(f"Service {slabel}: port must be 1..65535.")
                if svc.protocol not in ("tcp", "udp"):
                    problems.append(f"Service {slabel}: protocol must be tcp or udp.")
                if svc.exposure not in ("internal", "public"):
                    problems.append(f"Service {slabel}: exposure must be internal or public.")
                if svc.auth not in AUTH_LEVELS:
                    problems.append(f"Service {slabel}: unknown authentication level '{svc.auth}'.")
                if svc.bound_to and dev.iface(svc.bound_to) is None:
                    problems.append(f"Service {slabel}: bound interface '{svc.bound_to}' does not exist.")
                key = f"{svc.name}:{svc.port}:{svc.protocol}"
                if key in seen_svcs:
                    problems.append(f"Service {slabel} is defined more than once.")
                seen_svcs.add(key)

            seen_rules: set[str] = set()
            for rule in dev.rules:
                rlabel = f"{label} / {rule.name}"
                if rule.id in seen_rules:
                    problems.append(f"Rule '{rlabel}' has a duplicate id.")
                seen_rules.add(rule.id)
                if not rule.name.strip():
                    problems.append(f"Device '{label}' has an unnamed rule.")
                if rule.action not in ("allow", "deny"):
                    problems.append(f"Rule '{rlabel}': action must be allow or deny.")
                if rule.protocol not in PROTOCOLS:
                    problems.append(f"Rule '{rlabel}': protocol must be any, tcp or udp.")
                for zid in rule.src_zones + rule.dst_zones:
                    if zid != "any" and zid not in zone_ids:
                        problems.append(f"Rule '{rlabel}' references an unknown zone '{zid}'.")
                for cidr in rule.src_cidrs + rule.dst_cidrs:
                    if parse_network(cidr) is None:
                        problems.append(f"Rule '{rlabel}': '{cidr}' is not a valid IPv4 network.")
                for s in rule.services:
                    if s not in SERVICE_CATALOG and s != "any":
                        problems.append(f"Rule '{rlabel}': unknown service '{s}'.")

            for route in dev.routes:
                if parse_network(route.destination) is None:
                    problems.append(f"Device '{label}': static route '{route.destination}' is not a valid network.")
                if route.interface and dev.iface(route.interface) is None:
                    problems.append(f"Device '{label}': static route uses unknown interface '{route.interface}'.")
                if not route.interface and not route.destination:
                    problems.append(f"Device '{label}' has an empty static route.")

            seen_nats: set[str] = set()
            for nr in dev.nat_rules:
                nlabel = f"{label} / {nr.name}"
                if nr.id in seen_nats:
                    problems.append(f"NAT rule '{nlabel}' has a duplicate id.")
                seen_nats.add(nr.id)
                if not nr.name.strip():
                    problems.append(f"Device '{label}' has an unnamed NAT rule.")
                if nr.kind not in ("dnat", "snat"):
                    problems.append(f"NAT rule '{nlabel}': kind must be dnat or snat.")
                if nr.interface and dev.iface(nr.interface) is None:
                    problems.append(f"NAT rule '{nlabel}' uses unknown interface '{nr.interface}'.")
                if nr.kind == "dnat":
                    net = parse_network(nr.match) if nr.match else None
                    if net is None or net.prefixlen != 32:
                        problems.append(
                            f"NAT rule '{nlabel}': DNAT match '{nr.match}' must be a single IPv4 address."
                        )
                    if not valid_ipv4(nr.translate_to):
                        problems.append(
                            f"NAT rule '{nlabel}': DNAT target '{nr.translate_to}' must be a valid IPv4 address."
                        )
                elif nr.kind == "snat":
                    if nr.match and parse_network(nr.match) is None:
                        problems.append(f"NAT rule '{nlabel}': SNAT match '{nr.match}' is not a valid IPv4 network.")
                    if nr.translate_to and not valid_ipv4(nr.translate_to):
                        problems.append(
                            f"NAT rule '{nlabel}': SNAT target '{nr.translate_to}' is not a valid IPv4 address."
                        )

        # Links
        used_ifaces: dict[tuple[str, str], str] = {}
        seen_pairs: set[frozenset[str]] = set()
        for ln in self.links:
            lname = ln.label or ln.id
            a = self.device(ln.a_device)
            b = self.device(ln.b_device)
            if a is None or b is None:
                problems.append(f"Link '{lname}' references a device that does not exist.")
                continue
            if ln.a_device == ln.b_device:
                problems.append(f"Link '{lname}' connects device '{a.name}' to itself.")
            if a.iface(ln.a_iface) is None:
                problems.append(f"Link '{lname}': interface '{ln.a_iface}' does not exist on '{a.name}'.")
            if b.iface(ln.b_iface) is None:
                problems.append(f"Link '{lname}': interface '{ln.b_iface}' does not exist on '{b.name}'.")
            for key in ((ln.a_device, ln.a_iface), (ln.b_device, ln.b_iface)):
                if key in used_ifaces:
                    problems.append(
                        f"Interface '{key[1]}' on '{self.device(key[0]).name if self.device(key[0]) else key[0]}' "
                        f"is used by more than one link."
                    )
                used_ifaces[key] = ln.id
            pair = frozenset((ln.a_device, ln.b_device))
            if len(pair) == 2:
                if pair in seen_pairs:
                    problems.append(f"Devices '{a.name}' and '{b.name}' are connected by more than one link.")
                seen_pairs.add(pair)

        # Requirements
        for req in self.requirements:
            rlabel = req.name or req.id
            if req.source not in dev_ids:
                problems.append(f"Requirement '{rlabel}' references a source device that does not exist.")
            if req.destination not in dev_ids:
                problems.append(f"Requirement '{rlabel}' references a destination device that does not exist.")
            if req.source and req.source == req.destination:
                problems.append(f"Requirement '{rlabel}' has the same source and destination.")
            if req.service != ANY_SERVICE and req.service not in SERVICE_CATALOG:
                problems.append(f"Requirement '{rlabel}': unknown service '{req.service}'.")

        return problems

    # -- serialisation -----------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "devices": _d(self.devices),
            "links": _d(self.links),
            "zones": _d(self.zones),
            "vlans": _d(self.vlans),
            "requirements": _d(self.requirements),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Project":
        if not isinstance(data, dict):
            raise ValueError("Project data must be a JSON object.")
        version = data.get("schema_version", SCHEMA_VERSION)
        try:
            version = int(version)
        except (TypeError, ValueError):
            raise ValueError("Project schema_version is not a number.") from None
        if version > SCHEMA_VERSION:
            raise ValueError(
                f"Project schema version {version} is newer than this build supports ({SCHEMA_VERSION})."
            )
        zones = [Zone.from_dict(z) for z in _list_of(data, "zones") if isinstance(z, dict)]
        project = cls(
            id=str(data.get("id") or new_id("prj")),
            name=str(data.get("name") or "Untitled Network"),
            description=str(data.get("description") or ""),
            devices=[Device.from_dict(d) for d in _list_of(data, "devices") if isinstance(d, dict)],
            links=[Link.from_dict(ln) for ln in _list_of(data, "links") if isinstance(ln, dict)],
            zones=zones,
            vlans=[VLAN.from_dict(v) for v in _list_of(data, "vlans") if isinstance(v, dict)],
            requirements=[Requirement.from_dict(r) for r in _list_of(data, "requirements") if isinstance(r, dict)],
            created_at=str(data.get("created_at") or now_iso()),
            updated_at=str(data.get("updated_at") or now_iso()),
            schema_version=version,
        )
        return project


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


def default_zones() -> list[Zone]:
    return [
        Zone(id="z-untrusted", name="Untrusted", trust=0, color="#7A4A46", description="External networks. Treated as attacker-controlled."),
        Zone(id="z-dmz", name="DMZ", trust=30, color="#8A6E38", description="Public-facing services with limited trust."),
        Zone(id="z-internal", name="Internal", trust=60, color="#4E6472", description="Internal user and application networks."),
        Zone(id="z-management", name="Management", trust=90, color="#5E6B52", description="Administrative network and jump hosts."),
    ]


def new_project(name: str = "Untitled Network", description: str = "") -> Project:
    """Create an empty project with the four standard zones."""
    return Project(name=name, description=description, zones=default_zones())


def new_device(project: Project, kind: str, x: float = 0.0, y: float = 0.0) -> Device:
    """Create a device with sensible default interfaces (unconfigured)."""
    kind = kind if kind in DEVICE_KINDS else "server"
    name = project.next_device_name(kind)
    dev = Device(name=name, kind=kind, x=x, y=y)
    if project.zones:
        # Default zone: internal if it exists, otherwise the highest-trust zone.
        internal = next((z for z in project.zones if z.id == "z-internal"), None)
        dev.zone = internal.id if internal else max(project.zones, key=lambda z: z.trust).id
    if kind == "switch":
        dev.interfaces = [
            Interface(name="ge-0/0/1", mode="access", vlan=1),
            Interface(name="ge-0/0/2", mode="access", vlan=1),
            Interface(name="ge-0/0/3", mode="access", vlan=1),
            Interface(name="ge-0/0/4", mode="access", vlan=1),
        ]
        dev.default_action = "allow"
    elif kind in ("segment", "access_point"):
        dev.interfaces = [
            Interface(name=f"port{n}", mode="access", vlan=1) for n in range(1, 5)
        ]
        dev.default_action = "allow"
    elif kind == "router":
        dev.interfaces = [Interface(name="eth0", mode="routed"), Interface(name="eth1", mode="routed")]
        dev.default_action = "allow"
    elif kind == "firewall":
        dev.interfaces = [Interface(name="eth0", mode="routed"), Interface(name="eth1", mode="routed")]
        dev.default_action = "deny"
        dev.inspection = True
    elif kind == "server":
        dev.interfaces = [Interface(name="eth0", mode="routed")]
        dev.criticality = "high"
    elif kind == "workstation":
        dev.interfaces = [Interface(name="eth0", mode="routed")]
        dev.criticality = "normal"
    elif kind == "ids":
        dev.interfaces = [Interface(name="monitor0", mode="access", vlan=1)]
    return dev
