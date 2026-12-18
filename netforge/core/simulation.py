"""Controlled security simulation on the abstract network model.

Scenarios are non-destructive: they search the abstract graph built by
:mod:`netforge.core.reachability` and produce *synthetic* events that describe
what an abstract actor could attempt.  No packets are sent and no real
systems are contacted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import (
    DEVICE_KINDS,
    EGRESS_SERVICES,
    HIGH_TRUST_MIN,
    MANAGEMENT_SERVICES,
    REMOTE_SERVICES,
    UNTRUSTED_TRUST_MAX,
    Device,
    Project,
    Service,
    now_iso,
)
from .reachability import PathResult, ReachabilityEngine, service_label

# ---------------------------------------------------------------------------
# Scenario catalogue
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    category: str
    tactic: str
    description: str
    objective: str
    entry_mode: str  # untrusted | workstations | servers
    target_mode: str  # public_services | internal_services | ransomware | egress | management | all_services


SCENARIOS: list[Scenario] = [
    Scenario(
        id="perimeter-breach",
        name="Perimeter Breach",
        category="Perimeter",
        tactic="Initial Access",
        description=(
            "An external actor on the untrusted network tries to reach every service that is marked "
            "public-facing. Paths are traced through firewalls, routers and switches."
        ),
        objective="Reach at least one public-facing service from an untrusted entry device.",
        entry_mode="untrusted",
        target_mode="public_services",
    ),
    Scenario(
        id="lateral-movement",
        name="Lateral Movement",
        category="Lateral Movement",
        tactic="Lateral Movement",
        description=(
            "A compromised workstation tries to reach internal services on servers. "
            "The scenario shows how far one foothold reaches across segments and zones."
        ),
        objective="Reach internal server services from a workstation.",
        entry_mode="workstations",
        target_mode="internal_services",
    ),
    Scenario(
        id="ransomware",
        name="Ransomware Propagation",
        category="Impact",
        tactic="Impact",
        description=(
            "A compromised workstation tries to reach SMB (445) and RDP (3389) on other hosts. "
            "These services are commonly abused for file encryption and remote control."
        ),
        objective="Reach SMB or RDP on another host from a workstation.",
        entry_mode="workstations",
        target_mode="ransomware",
    ),
    Scenario(
        id="data-exfiltration",
        name="Data Exfiltration",
        category="Exfiltration",
        tactic="Exfiltration",
        description=(
            "A compromised server tries to reach egress services (HTTPS, DNS, HTTP, SMTP, SSH, FTP) "
            "on untrusted anchor devices. Blocked flows show that egress filtering works."
        ),
        objective="Reach an external egress service from a server.",
        entry_mode="servers",
        target_mode="egress",
    ),
    Scenario(
        id="mgmt-exposure",
        name="Management Plane Access",
        category="Access Control",
        tactic="Privilege Escalation",
        description=(
            "A workstation tries to reach management services (SSH, RDP, Telnet, SNMP, VNC) on other "
            "devices, including servers, firewalls and routers."
        ),
        objective="Reach a management service from a workstation.",
        entry_mode="workstations",
        target_mode="management",
    ),
    Scenario(
        id="insider-sweep",
        name="Insider Recon Sweep",
        category="Discovery",
        tactic="Discovery",
        description=(
            "A workstation enumerates every reachable service in the topology. "
            "The result measures how flat the network is."
        ),
        objective="Map every service reachable from one workstation.",
        entry_mode="workstations",
        target_mode="all_services",
    ),
]

SCENARIO_BY_ID: dict[str, Scenario] = {s.id: s for s in SCENARIOS}
#: Scenarios that the security analysis runs automatically.
ANALYSIS_SCENARIO_IDS: list[str] = [
    "perimeter-breach",
    "lateral-movement",
    "ransomware",
    "data-exfiltration",
    "mgmt-exposure",
]

DEFAULT_MAX_PAIRS = 120


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


def format_offset(seconds: int) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"T+{h}:{m:02d}:{s:02d}"
    return f"T+{m:02d}:{s:02d}"


def flow_key(scenario_id: str, entry_id: str, target_id: str, service_name: str) -> str:
    return f"{scenario_id}|{entry_id}|{target_id}|{service_name}"


@dataclass
class AttackPath:
    scenario_id: str
    entry_device: str
    entry_name: str
    target_device: str
    target_name: str
    service: str
    service_label: str
    port: int
    protocol: str
    exposure: str
    reachable: bool
    dst_ip: str = ""
    steps: list[dict] = field(default_factory=list)
    node_ids: list[str] = field(default_factory=list)
    link_ids: list[str] = field(default_factory=list)
    zones_crossed: list[str] = field(default_factory=list)
    inspected: bool = False
    monitored: bool = False
    logged: bool = False
    blocked_at: str = ""
    blocked_at_name: str = ""
    blocked_reason: str = ""
    blocked_rule: str = ""
    risk: int = 0

    @property
    def key(self) -> str:
        return flow_key(self.scenario_id, self.entry_device, self.target_device, self.service)

    @property
    def detected(self) -> bool:
        return self.monitored or self.logged

    @property
    def endpoint(self) -> str:
        return f"{self.service_label}/{self.port}"

    def path_text(self) -> str:
        names: list[str] = []
        for st in self.steps:
            nm = st.get("device_name", "")
            mech = st.get("mechanism", "")
            if mech == "deny":
                names.append(f"{nm} [deny]")
            elif st.get("rule_name"):
                names.append(f"{nm} [{st['rule_name']}]")
            elif mech == "firewall":
                names.append(f"{nm} [default allow]")
            elif nm:
                names.append(nm)
        return " → ".join(names)

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id,
            "entry_device": self.entry_device,
            "entry_name": self.entry_name,
            "target_device": self.target_device,
            "target_name": self.target_name,
            "service": self.service,
            "service_label": self.service_label,
            "port": self.port,
            "protocol": self.protocol,
            "exposure": self.exposure,
            "reachable": self.reachable,
            "dst_ip": self.dst_ip,
            "steps": self.steps,
            "node_ids": list(self.node_ids),
            "link_ids": list(self.link_ids),
            "zones_crossed": list(self.zones_crossed),
            "inspected": self.inspected,
            "monitored": self.monitored,
            "logged": self.logged,
            "blocked_at": self.blocked_at,
            "blocked_at_name": self.blocked_at_name,
            "blocked_reason": self.blocked_reason,
            "blocked_rule": self.blocked_rule,
            "risk": self.risk,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AttackPath":
        return cls(
            scenario_id=str(data.get("scenario_id") or ""),
            entry_device=str(data.get("entry_device") or ""),
            entry_name=str(data.get("entry_name") or ""),
            target_device=str(data.get("target_device") or ""),
            target_name=str(data.get("target_name") or ""),
            service=str(data.get("service") or ""),
            service_label=str(data.get("service_label") or ""),
            port=int(data.get("port", 0)),
            protocol=str(data.get("protocol") or ""),
            exposure=str(data.get("exposure") or "internal"),
            reachable=bool(data.get("reachable")),
            dst_ip=str(data.get("dst_ip") or ""),
            steps=list(data.get("steps") or []),
            node_ids=[str(x) for x in data.get("node_ids", [])],
            link_ids=[str(x) for x in data.get("link_ids", [])],
            zones_crossed=[str(x) for x in data.get("zones_crossed", [])],
            inspected=bool(data.get("inspected")),
            monitored=bool(data.get("monitored")),
            logged=bool(data.get("logged")),
            blocked_at=str(data.get("blocked_at") or ""),
            blocked_at_name=str(data.get("blocked_at_name") or ""),
            blocked_reason=str(data.get("blocked_reason") or ""),
            blocked_rule=str(data.get("blocked_rule") or ""),
            risk=int(data.get("risk", 0)),
        )


@dataclass
class SimulationEvent:
    seq: int
    offset: int
    type: str  # attempt | control | alert | success | blocked
    severity: str  # info | low | medium | high | critical
    tactic: str
    device_id: str
    device_name: str
    message: str
    flow_key: str = ""

    @property
    def time_label(self) -> str:
        return format_offset(self.offset)

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "offset": self.offset,
            "type": self.type,
            "severity": self.severity,
            "tactic": self.tactic,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "message": self.message,
            "flow_key": self.flow_key,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SimulationEvent":
        return cls(
            seq=int(data.get("seq", 0)),
            offset=int(data.get("offset", 0)),
            type=str(data.get("type") or "attempt"),
            severity=str(data.get("severity") or "info"),
            tactic=str(data.get("tactic") or ""),
            device_id=str(data.get("device_id") or ""),
            device_name=str(data.get("device_name") or ""),
            message=str(data.get("message") or ""),
            flow_key=str(data.get("flow_key") or ""),
        )


@dataclass
class SimulationResult:
    scenario_id: str
    scenario_name: str = ""
    category: str = ""
    tactic: str = ""
    description: str = ""
    objective: str = ""
    ran_at: str = field(default_factory=now_iso)
    entries: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)
    paths: list[AttackPath] = field(default_factory=list)
    events: list[SimulationEvent] = field(default_factory=list)
    truncated: bool = False
    note: str = ""

    # -- views -------------------------------------------------------------

    @property
    def allowed_paths(self) -> list[AttackPath]:
        return [p for p in self.paths if p.reachable]

    @property
    def blocked_paths(self) -> list[AttackPath]:
        return [p for p in self.paths if not p.reachable]

    @property
    def objectives_reached(self) -> int:
        return sum(1 for p in self.paths if p.reachable)

    @property
    def alert_events(self) -> list[SimulationEvent]:
        return [e for e in self.events if e.type == "alert"]

    def metrics(self) -> dict[str, Any]:
        attempts = len(self.paths)
        reachable = self.objectives_reached
        blocked = attempts - reachable
        monitored = sum(1 for p in self.allowed_paths if p.monitored)
        logged = sum(1 for p in self.allowed_paths if p.logged)
        detected = sum(1 for p in self.allowed_paths if p.detected)
        return {
            "entries": len(self.entries),
            "attempts": attempts,
            "reachable": reachable,
            "blocked": blocked,
            "objectives_reached": reachable,
            "alerts": len(self.alert_events),
            "monitored": monitored,
            "logged": logged,
            "detected": detected,
            "success_rate": round(reachable / attempts, 3) if attempts else 0.0,
            "block_rate": round(blocked / attempts, 3) if attempts else 0.0,
            "detection_rate": round(detected / reachable, 3) if reachable else 0.0,
            "truncated": self.truncated,
        }

    def path_by_key(self, key: str) -> AttackPath | None:
        for p in self.paths:
            if p.key == key:
                return p
        return None

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "category": self.category,
            "tactic": self.tactic,
            "description": self.description,
            "objective": self.objective,
            "ran_at": self.ran_at,
            "entries": list(self.entries),
            "params": dict(self.params),
            "paths": [p.to_dict() for p in self.paths],
            "events": [e.to_dict() for e in self.events],
            "truncated": self.truncated,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SimulationResult":
        return cls(
            scenario_id=str(data.get("scenario_id") or ""),
            scenario_name=str(data.get("scenario_name") or ""),
            category=str(data.get("category") or ""),
            tactic=str(data.get("tactic") or ""),
            description=str(data.get("description") or ""),
            objective=str(data.get("objective") or ""),
            ran_at=str(data.get("ran_at") or now_iso()),
            entries=[str(x) for x in data.get("entries", [])],
            params=dict(data.get("params") or {}),
            paths=[AttackPath.from_dict(p) for p in data.get("paths", []) if isinstance(p, dict)],
            events=[SimulationEvent.from_dict(e) for e in data.get("events", []) if isinstance(e, dict)],
            truncated=bool(data.get("truncated", False)),
            note=str(data.get("note") or ""),
        )


# ---------------------------------------------------------------------------
# Entry and target selection
# ---------------------------------------------------------------------------


def _sorted_devices(devices: list[Device]) -> list[Device]:
    return sorted(devices, key=lambda d: (d.name.lower(), d.id))


def resolve_entries(project: Project, scenario: Scenario, entry_override: str = "") -> list[Device]:
    """Devices that start the scenario."""
    if entry_override:
        dev = project.device(entry_override)
        return [dev] if dev is not None else []
    if scenario.entry_mode == "untrusted":
        return _sorted_devices(
            [d for d in project.devices if project.zone_trust(d.zone) <= UNTRUSTED_TRUST_MAX and d.kind != "ids"]
        )
    if scenario.entry_mode == "workstations":
        # User footholds exclude workstations in high-trust administrative zones.
        return _sorted_devices(
            [d for d in project.devices if d.kind == "workstation" and project.zone_trust(d.zone) < HIGH_TRUST_MIN]
        )
    if scenario.entry_mode == "servers":
        return _sorted_devices([d for d in project.devices if d.kind == "server"])
    return []


def resolve_targets(project: Project, scenario: Scenario, entries: list[Device]) -> list[tuple[Device, Service]]:
    """Services the scenario tries to reach, sorted deterministically."""
    entry_ids = {d.id for d in entries}
    out: list[tuple[Device, Service]] = []
    for dev in _sorted_devices(project.devices):
        if dev.id in entry_ids or dev.kind == "ids":
            continue
        trust = project.zone_trust(dev.zone)
        for svc in dev.services:
            if not svc.enabled:
                continue
            mode = scenario.target_mode
            if mode == "public_services":
                if svc.exposure == "public" and trust > UNTRUSTED_TRUST_MAX:
                    out.append((dev, svc))
            elif mode == "internal_services":
                if dev.kind == "server" and svc.exposure == "internal":
                    out.append((dev, svc))
            elif mode == "ransomware":
                if svc.name in REMOTE_SERVICES:
                    out.append((dev, svc))
            elif mode == "egress":
                if trust <= UNTRUSTED_TRUST_MAX and svc.exposure == "public" and svc.name in EGRESS_SERVICES:
                    out.append((dev, svc))
            elif mode == "management":
                if svc.name in MANAGEMENT_SERVICES:
                    out.append((dev, svc))
            elif mode == "all_services":
                out.append((dev, svc))
    out.sort(key=lambda pair: (pair[0].name.lower(), pair[0].id, pair[1].name, pair[1].port))
    return out


def _path_risk(project: Project, target: Device, svc: Service, reachable: bool,
               inspected: bool, monitored: bool, logged: bool) -> int:
    if not reachable:
        return 0
    score = svc.risk_weight
    if target.criticality == "critical":
        score += 15
    elif target.criticality == "high":
        score += 8
    if svc.exposure == "public":
        score += 6
    if svc.cleartext:
        score += 4
    if not inspected:
        score += 10
    if monitored:
        score -= 10
    if logged:
        score -= 4
    return max(0, min(100, score))


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def run_scenario(
    project: Project,
    scenario_id: str,
    *,
    entry_override: str = "",
    max_pairs: int = DEFAULT_MAX_PAIRS,
    engine: ReachabilityEngine | None = None,
) -> SimulationResult:
    """Run one non-destructive scenario and return paths plus synthetic events."""
    scenario = SCENARIO_BY_ID.get(scenario_id)
    if scenario is None:
        raise ValueError(f"Unknown scenario: {scenario_id}")
    engine = engine or ReachabilityEngine(project)
    result = SimulationResult(
        scenario_id=scenario.id,
        scenario_name=scenario.name,
        category=scenario.category,
        tactic=scenario.tactic,
        description=scenario.description,
        objective=scenario.objective,
        params={"entry_override": entry_override, "max_pairs": max_pairs},
    )

    entries = resolve_entries(project, scenario, entry_override)
    result.entries = [e.id for e in entries]
    if not entries:
        result.note = {
            "untrusted": "No untrusted entry device is present. Add a device in a zone with trust 0–10.",
            "workstations": "No user workstation is present (workstations in high-trust zones are not treated as footholds).",
            "servers": "No server is present. Add a server to model a compromised internal host.",
        }.get(scenario.entry_mode, "No entry device is available for this scenario.")
        return result

    targets = resolve_targets(project, scenario, entries)
    if not targets:
        result.note = "No target service matches this scenario in the current topology."
        return result

    pairs: list[tuple[Device, Device, Service]] = []
    for entry in entries:
        for tdev, svc in targets:
            pairs.append((entry, tdev, svc))
    pairs.sort(key=lambda p: (p[0].name.lower(), p[0].id, p[1].name.lower(), p[1].id, p[2].name, p[2].port))
    if len(pairs) > max_pairs:
        pairs = pairs[:max_pairs]
        result.truncated = True

    events: list[SimulationEvent] = []
    clock = 0
    seq = 0

    def add_event(offset: int, etype: str, severity: str, dev_id: str, dev_name: str, message: str, key: str) -> None:
        nonlocal seq
        seq += 1
        events.append(
            SimulationEvent(
                seq=seq,
                offset=offset,
                type=etype,
                severity=severity,
                tactic=scenario.tactic,
                device_id=dev_id,
                device_name=dev_name,
                message=message,
                flow_key=key,
            )
        )

    for idx, (entry, tdev, svc) in enumerate(pairs):
        res: PathResult = engine.find_path(entry.id, tdev.id, svc)
        key = flow_key(scenario.id, entry.id, tdev.id, svc.name)
        blocked_name = ""
        if res.blocked_at:
            bdev = project.device(res.blocked_at)
            blocked_name = bdev.name if bdev else res.blocked_at
        path = AttackPath(
            scenario_id=scenario.id,
            entry_device=entry.id,
            entry_name=entry.name,
            target_device=tdev.id,
            target_name=tdev.name,
            service=svc.name,
            service_label=svc.label,
            port=svc.port,
            protocol=svc.protocol,
            exposure=svc.exposure,
            reachable=res.reachable,
            dst_ip=res.dst_ip,
            steps=[s.to_dict() for s in res.steps],
            node_ids=list(res.node_ids),
            link_ids=list(res.link_ids),
            zones_crossed=list(res.zones_crossed),
            inspected=res.inspected,
            monitored=res.monitored,
            logged=res.logged,
            blocked_at=res.blocked_at,
            blocked_at_name=blocked_name,
            blocked_reason=res.blocked_reason,
            blocked_rule=res.blocked_rule,
            risk=_path_risk(project, tdev, svc, res.reachable, res.inspected, res.monitored, res.logged),
        )
        result.paths.append(path)

        clock += 12 + ((idx * 7) % 11) * 2
        add_event(
            clock,
            "attempt",
            "info",
            entry.id,
            entry.name,
            f"{entry.name} attempts to reach {svc.label}/{svc.port} ({svc.protocol}) on {tdev.name} ({res.dst_ip or 'no address'}).",
            key,
        )

        if res.reachable:
            for st in res.steps:
                if st.mechanism in ("firewall", "acl"):
                    if st.rule_name or st.logged:
                        clock += 4
                        how = f"rule '{st.rule_name}'" if st.rule_name else "default action"
                        extra = " · traffic logged" if st.logged else ""
                        add_event(
                            clock,
                            "control",
                            "info",
                            st.device_id,
                            st.device_name,
                            f"{st.device_name}: allowed by {how} for {svc.label}/{svc.port} from {entry.name} to {tdev.name}{extra}.",
                            key,
                        )
                if st.monitored:
                    clock += 3
                    where = f"VLAN {st.vlan}" if st.vlan is not None else "the unmanaged segment"
                    add_event(
                        clock,
                        "alert",
                        "medium",
                        st.device_id,
                        st.device_name,
                        f"IDS sensor monitored {svc.label}/{svc.port} from {entry.name} to {tdev.name} on {st.device_name} ({where}).",
                        key,
                    )
            clock += 5
            sev = "critical" if tdev.criticality == "critical" else "high"
            add_event(
                clock,
                "success",
                sev,
                tdev.id,
                tdev.name,
                f"Objective reached: {entry.name} can reach {svc.label}/{svc.port} on {tdev.name}.",
                key,
            )
        else:
            clock += 4
            add_event(
                clock,
                "blocked",
                "info",
                res.blocked_at or tdev.id,
                blocked_name or tdev.name,
                f"Blocked ({entry.name} → {tdev.name} {svc.label}/{svc.port}): {res.blocked_reason or 'no path'}",
                key,
            )
            deny_step = next((s for s in reversed(res.steps) if s.mechanism == "deny"), None)
            if deny_step is not None and deny_step.logged:
                clock += 2
                add_event(
                    clock,
                    "alert",
                    "low",
                    deny_step.device_id,
                    deny_step.device_name,
                    f"{deny_step.device_name}: denied {svc.label}/{svc.port} from {entry.name} to {tdev.name} and logged the event.",
                    key,
                )

    result.events = events
    return result


def run_all_scenarios(project: Project, max_pairs: int = DEFAULT_MAX_PAIRS) -> dict[str, SimulationResult]:
    """Run the analysis scenarios with one shared reachability engine."""
    engine = ReachabilityEngine(project)
    out: dict[str, SimulationResult] = {}
    for sid in ANALYSIS_SCENARIO_IDS:
        out[sid] = run_scenario(project, sid, max_pairs=max_pairs, engine=engine)
    return out
