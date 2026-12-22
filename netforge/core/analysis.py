"""Security analysis engine for NETFORGE.

The analysis runs the scenario simulations from :mod:`netforge.core.simulation`
on the current topology and turns the results into evidence-backed findings.

* **Red Team** perspective: what an actor can reach (exposure and attack paths).
* **Blue Team** perspective: how well segmentation, policy and monitoring hold.

Both perspectives use the same underlying model, flows and findings.  They
differ only in which findings and metrics they surface.

Nothing here is invented: every finding is generated from model fields or
from paths returned by the reachability engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .findings import (
    SEVERITY_ORDER,
    Finding,
    make_finding,
    posture_from_findings,
    severity_counts,
    severity_rank,
)
from .models import (
    ANY_SERVICE,
    EGRESS_SERVICES,
    HOST_KINDS,
    MANAGEMENT_SERVICES,
    REMOTE_SERVICES,
    UNTRUSTED_TRUST_MAX,
    Device,
    Project,
    Service,
    now_iso,
)
from .reachability import (
    PathResult,
    ReachabilityEngine,
    any_service,
    describe_path,
    describe_rule,
    rule_is_any_service,
    rule_is_unrestricted_dest,
    rule_is_unrestricted_source,
)
from .simulation import (
    ANALYSIS_SCENARIO_IDS,
    SCENARIO_BY_ID,
    AttackPath,
    SimulationResult,
    run_scenario,
)

LIMITATIONS: list[str] = [
    "Simulation runs on an abstract network model. It does not send packets or execute attacks against real systems.",
    "Routers and firewalls use connected subnets and static routes. Dynamic routing protocols are not modelled.",
    "NAT is modelled as first-match address translation on routers and firewalls: DNAT rewrites the destination before the policy lookup, SNAT rewrites the source on egress. Port translation, NAT pools, VPN tunnels and inspection of encrypted payloads are not modelled.",
    "A stateful firewall permits reply traffic for an established flow; a stateless firewall or router ACL must allow the reply direction with an explicit rule. Return routing is assumed to follow the forward path in reverse.",
    "A service is assumed to listen on every enabled routed interface of its host unless it is bound to one interface.",
    "Only flows to modelled services are evaluated. Unmodelled assets, services and controls cannot be assessed.",
]


# ---------------------------------------------------------------------------
# Path text helpers
# ---------------------------------------------------------------------------


def describe_attack_path(path: AttackPath) -> str:
    """Render a stored attack path (list of step dicts) as readable text."""
    parts: list[str] = []
    for st in path.steps:
        seg = str(st.get("device_name", ""))
        ing, egr = st.get("ingress_iface", ""), st.get("egress_iface", "")
        if ing and egr:
            seg += f" ({ing}→{egr})"
        elif egr:
            seg += f" ({egr})"
        ann: list[str] = []
        mech = st.get("mechanism", "")
        if mech in ("firewall", "deliver"):
            if mech == "firewall" or st.get("rule_name") or st.get("note"):
                ann.append(f"rule {st['rule_name']}" if st.get("rule_name") else (st.get("note") or "default allow"))
            if st.get("inspected"):
                ann.append("inspected")
        elif mech == "acl":
            ann.append(f"ACL {st.get('rule_name')}" if st.get("rule_name") else (st.get("note") or "ACL allow"))
        elif mech == "deny":
            ann.append(st.get("note") or "denied")
        elif mech == "l2" and st.get("vlan"):
            ann.append(f"VLAN {st['vlan']}")
        if st.get("dnat_from") and st.get("dnat_to"):
            ann.append(f"DNAT {st['dnat_from']}→{st['dnat_to']}")
        if st.get("snat_from") and st.get("snat_to"):
            ann.append(f"SNAT {st['snat_from']}→{st['snat_to']}")
        if st.get("monitored"):
            ann.append("monitored")
        if st.get("logged") and mech != "deny":
            ann.append("logged")
        if ann:
            seg += " [" + ", ".join(ann) + "]"
        parts.append(seg)
    return " → ".join(parts)


def _path_evidence(path: AttackPath) -> str:
    return f"{path.entry_name} → … → {path.target_name}: {path.service_label}/{path.port} · {describe_attack_path(path)}"


def _zone_subnet_label(project: Project, dev: Device) -> str:
    zone = project.zone_name(dev.zone)
    nets = [str(i.network()) for i in dev.routed_interfaces()[:1]]
    return f"{zone} · {nets[0]}" if nets else zone


def _zone_names(project: Project, zone_ids: Iterable[str]) -> str:
    return ", ".join(project.zone_name(z) for z in zone_ids)


# ---------------------------------------------------------------------------
# Layer 2 domain discovery (used by SHARED-L2-DOMAIN findings)
# ---------------------------------------------------------------------------


def l2_zone_domains(project: Project) -> list[dict[str, Any]]:
    """Find Layer 2 broadcast domains that contain endpoints from 2+ zones."""
    switches = {d.id: d for d in project.devices if d.kind == "switch"}
    hubs = {d.id: d for d in project.devices if d.kind in ("access_point", "segment")}
    endpoints = {d.id: d for d in project.devices if d.kind in HOST_KINDS}
    l2_nodes = set(switches) | set(hubs)
    if not l2_nodes:
        return []

    vlans: set[int] = set()
    for sw in switches.values():
        for i in sw.interfaces:
            if i.mode == "access" and i.vlan:
                vlans.add(i.vlan)
            elif i.mode == "trunk":
                vlans.update(v for v in i.trunk_vlans if v)
                if i.vlan:
                    vlans.add(i.vlan)
    for v in project.vlans:
        if 1 <= v.vid <= 4094:
            vlans.add(v.vid)

    def port_allows(dev: Device, iface_name: str, vlan: int | None) -> bool:
        if vlan is None:
            return True
        if dev.kind != "switch":
            return True
        iface = dev.iface(iface_name)
        if iface is None:
            return False
        return vlan in iface.allowed_vlans()

    def attached_endpoints(node_ids: set[str], vlan: int | None) -> list[Device]:
        seen: dict[str, Device] = {}
        for link in project.links:
            if not link.enabled:
                continue
            for local_id, local_if, other_id, other_if in (
                (link.a_device, link.a_iface, link.b_device, link.b_iface),
                (link.b_device, link.b_iface, link.a_device, link.a_iface),
            ):
                if local_id not in node_ids or other_id not in endpoints:
                    continue
                node = switches.get(local_id) or hubs.get(local_id)
                if node is None:
                    continue
                if not port_allows(node, local_if, vlan):
                    continue
                seen[other_id] = endpoints[other_id]
        return sorted(seen.values(), key=lambda d: (d.name.lower(), d.id))

    found: dict[tuple, dict[str, Any]] = {}

    def record(vlan: int | None, nodes: set[str], eps: list[Device]) -> None:
        zones = list(dict.fromkeys(d.zone for d in eps if d.zone))
        if len(zones) < 2:
            return
        label = f"VLAN {vlan}" if vlan is not None else "Unmanaged segment"
        key = (vlan, tuple(sorted(e.id for e in eps)))
        if key in found:
            return
        found[key] = {
            "vlan": vlan,
            "label": label,
            "node_ids": sorted(nodes),
            "endpoints": eps,
            "zones": zones,
        }

    # VLAN-scoped domains.
    for vlan in sorted(vlans):
        parent: dict[str, str] = {nid: nid for nid in l2_nodes}

        def find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        for link in project.links:
            if not link.enabled:
                continue
            a, b = link.a_device, link.b_device
            if a not in l2_nodes or b not in l2_nodes:
                continue
            na, nb = switches.get(a) or hubs.get(a), switches.get(b) or hubs.get(b)
            if na is None or nb is None:
                continue
            a_ok = port_allows(na, link.a_iface, vlan)
            b_ok = port_allows(nb, link.b_iface, vlan)
            if a_ok and b_ok:
                union(a, b)

        comps: dict[str, set[str]] = {}
        for nid in l2_nodes:
            comps.setdefault(find(nid), set()).add(nid)
        for nodes in comps.values():
            if len(nodes) < 1:
                continue
            eps = attached_endpoints(nodes, vlan)
            record(vlan, nodes, eps)

    # Domains without a VLAN (hub-only islands not tied to a switch VLAN).
    parent2: dict[str, str] = {hid: hid for hid in hubs}

    def find2(x: str) -> str:
        while parent2[x] != x:
            parent2[x] = parent2[parent2[x]]
            x = parent2[x]
        return x

    for link in project.links:
        if link.enabled and link.a_device in hubs and link.b_device in hubs:
            ra, rb = find2(link.a_device), find2(link.b_device)
            if ra != rb:
                parent2[rb] = ra
    hub_comps: dict[str, set[str]] = {}
    for hid in hubs:
        hub_comps.setdefault(find2(hid), set()).add(hid)
    for nodes in hub_comps.values():
        eps = attached_endpoints(nodes, None)
        record(None, nodes, eps)

    return list(found.values())


# ---------------------------------------------------------------------------
# Finding generators
# ---------------------------------------------------------------------------


def _svc_of(dev: Device, path: AttackPath) -> Service | None:
    for s in dev.services:
        if s.name == path.service and s.port == path.port:
            return s
    return None


def _f_exposed_public(project: Project, runs: dict[str, SimulationResult]) -> list[Finding]:
    findings: list[Finding] = []
    grouped: dict[str, list[AttackPath]] = {}
    for p in runs["perimeter-breach"].allowed_paths:
        grouped.setdefault(p.target_device, []).append(p)
    for dev_id, paths in sorted(grouped.items(), key=lambda kv: kv[0]):
        dev = project.device(dev_id)
        if dev is None:
            continue
        paths = sorted(paths, key=lambda p: (-( _svc_of(dev, p).risk_weight if _svc_of(dev, p) else 40), p.service))
        svcs = [s for s in (_svc_of(dev, p) for p in paths) if s is not None]
        if not svcs:
            continue
        primary = svcs[0]
        names = list(dict.fromkeys(s.label for s in svcs))
        base = max(s.risk_weight for s in svcs)
        mods: list[tuple[str, int]] = []
        if any(s.cleartext for s in svcs):
            mods.append(("Cleartext protocol exposed", 12))
        if any(s.auth == "none" for s in svcs):
            mods.append(("Service has no authentication", 16))
        elif any(s.auth == "weak" for s in svcs):
            mods.append(("Weak authentication on exposed service", 8))
        if not any(p.inspected for p in paths):
            mods.append(("Traffic is not inspected by a firewall", 12))
        if all(p.monitored for p in paths):
            mods.append(("Traffic is monitored by an IDS sensor", -10))
        elif not any(p.monitored for p in paths):
            mods.append(("No IDS monitoring on reachable paths", 4))
        if dev.criticality == "critical":
            mods.append(("Target is a critical asset", 12))
        elif dev.criticality == "high":
            mods.append(("Target is a high-value asset", 6))

        if len(names) == 1:
            title = f"Public {names[0]} service reachable from the untrusted zone: {dev.name}"
        else:
            title = f"{len(names)} public services reachable from the untrusted zone: {dev.name}"
        findings.append(
            make_finding(
                "EXPOSED-SERVICE",
                dev.id,
                title=title,
                description=(
                    f"{dev.name} exposes {', '.join(names)} and at least one of these services is reachable "
                    f"from {len({p.entry_device for p in paths})} untrusted entry device(s) in the modelled topology."
                ),
                category="Exposure",
                perspective="red",
                base=base,
                modifiers=mods,
                affected_devices=[dev.id],
                affected_segments=[_zone_subnet_label(project, dev)],
                evidence=[_path_evidence(p) for p in paths],
                why_it_matters=(
                    "A service reachable from an untrusted network is directly exposed to attack. Without inspection, "
                    "monitoring or strong authentication, an attacker can probe and exploit it without leaving evidence."
                ),
                remediation=(
                    "Restrict the permit rule to the sources that really need access, require strong authentication and "
                    "encrypted protocols, enable firewall inspection, and place the server segment under IDS coverage. "
                    "If the service must not be public, change its exposure to internal."
                ),
                metrics={"services": names, "paths": len(paths), "primary_service": primary.name},
            )
        )
    return findings


def _f_lateral_movement(project: Project, runs: dict[str, SimulationResult]) -> list[Finding]:
    findings: list[Finding] = []
    allowed = runs["lateral-movement"].allowed_paths
    grouped: dict[str, list[AttackPath]] = {}
    for p in allowed:
        tdev = project.device(p.target_device)
        if tdev is None:
            continue
        grouped.setdefault(tdev.zone or "no-zone", []).append(p)
    for zone_id, paths in sorted(grouped.items()):
        targets = sorted({p.target_device for p in paths})
        entries = sorted({p.entry_device for p in paths})
        services = sorted({p.service for p in paths})
        pairs = {(p.target_device, p.service, p.port) for p in paths}
        mods: list[tuple[str, int]] = []
        if any(s in REMOTE_SERVICES for s in services):
            mods.append(("Remote file or desktop service reachable", 8))
        if all(not any(st.get("mechanism") in ("firewall", "acl") for st in p.steps) for p in paths):
            mods.append(("Paths cross no firewall or ACL", 10))
        if not any(p.inspected for p in paths):
            mods.append(("Paths are not inspected", 8))
        crits = [project.device(t).criticality for t in targets if project.device(t)]
        if "critical" in crits:
            mods.append(("Critical asset reachable", 10))
        elif "high" in crits:
            mods.append(("High-value asset reachable", 5))
        if len(pairs) >= 4:
            mods.append(("Broad reachability from workstations", 4))
        if all(p.monitored for p in paths):
            mods.append(("All paths are monitored by IDS", -10))
        zone = project.zone(zone_id)
        zname = zone.name if zone else "Unassigned"
        findings.append(
            make_finding(
                "LATERAL-MOVEMENT",
                zone_id,
                title=f"Workstations can reach {len(pairs)} internal service(s) in {zname}",
                description=(
                    f"From {len(entries)} workstation(s), {len(paths)} path(s) to internal services on "
                    f"{len(targets)} device(s) in zone {zname} are permitted by the modelled configuration."
                ),
                category="Segmentation",
                perspective="red",
                base=44,
                modifiers=mods,
                affected_devices=entries + targets,
                affected_segments=[f"{zname} ({_zone_subnet_label(project, project.device(targets[0]))})"]
                if targets and project.device(targets[0])
                else [zname],
                evidence=[f"{_path_evidence(p)}" for p in sorted(paths, key=lambda x: -x.risk)[:5]],
                why_it_matters=(
                    "One compromised workstation becomes a foothold for every reachable internal service. Flat user "
                    "and server networks let an attacker move from host to host without crossing a control point."
                ),
                remediation=(
                    "Put user and server networks in separate VLANs and route between them through a firewall that "
                    "permits only required flows. Disable unused services and monitor server segments with an IDS."
                ),
                metrics={"services": services, "paths": len(paths), "pair_count": len(pairs)},
            )
        )
    return findings


def _f_ransomware(project: Project, runs: dict[str, SimulationResult]) -> list[Finding]:
    paths = runs["ransomware"].allowed_paths
    if not paths:
        return []
    targets = sorted({p.target_device for p in paths})
    entries = sorted({p.entry_device for p in paths})
    services = sorted({p.service for p in paths})
    mods: list[tuple[str, int]] = []
    if all(not any(st.get("mechanism") in ("firewall", "acl") for st in p.steps) for p in paths):
        mods.append(("Paths cross no firewall or ACL", 8))
    if not any(p.inspected for p in paths):
        mods.append(("Paths are not inspected", 10))
    crits = [project.device(t).criticality for t in targets if project.device(t)]
    if "critical" in crits:
        mods.append(("Critical asset reachable", 5))
    if all(p.monitored for p in paths):
        mods.append(("All paths are monitored by IDS", -10))
    return [
        make_finding(
            "RANSOMWARE-PATH",
            "global",
            title=f"SMB/RDP reachable from workstation footholds ({len(paths)} path(s))",
            description=(
                f"{len(paths)} path(s) from {len(entries)} workstation(s) to {len(targets)} host(s) allow "
                f"{', '.join(s.upper() for s in services)}. These protocols are commonly used to spread ransomware."
            ),
            category="Exposure",
            perspective="red",
            base=58,
            modifiers=mods,
            affected_devices=entries + targets,
            affected_segments=sorted({project.zone_name(project.device(t).zone) for t in targets if project.device(t)}),
            evidence=[_path_evidence(p) for p in sorted(paths, key=lambda x: -x.risk)[:5]],
            why_it_matters=(
                "SMB and RDP give an attacker file access and remote control. When they are reachable between "
                "workstations, one infected host can encrypt or control its neighbours."
            ),
            remediation=(
                "Block workstation-to-workstation SMB (445) and RDP (3389) at the access layer and firewalls. "
                "Restrict these services to dedicated administration paths and alert on new connections."
            ),
            metrics={"services": services, "paths": len(paths)},
        )
    ]


def _f_exfiltration(project: Project, runs: dict[str, SimulationResult]) -> list[Finding]:
    findings: list[Finding] = []
    allowed = runs["data-exfiltration"].allowed_paths
    grouped: dict[str, list[AttackPath]] = {}
    for p in allowed:
        src = project.device(p.entry_device)
        if src is None:
            continue
        grouped.setdefault(src.zone or "no-zone", []).append(p)
    for zone_id, paths in sorted(grouped.items()):
        entries = sorted({p.entry_device for p in paths})
        targets = sorted({p.target_device for p in paths})
        services = sorted({p.service for p in paths})
        mods: list[tuple[str, int]] = []
        if not any(p.inspected for p in paths):
            mods.append(("Egress traffic is not inspected", 12))
        if not any(p.logged for p in paths):
            mods.append(("Egress permit rules do not log traffic", 8))
        if any(s in ("http", "ftp", "smtp") for s in services):
            mods.append(("Cleartext egress service permitted", 6))
        crits = [project.device(e).criticality for e in entries if project.device(e)]
        if "critical" in crits:
            mods.append(("Critical server can exfiltrate", 8))
        if all(p.monitored for p in paths):
            mods.append(("Egress paths are monitored by IDS", -10))
        zname = project.zone_name(zone_id)
        findings.append(
            make_finding(
                "DATA-EXFILTRATION",
                zone_id,
                title=f"Servers in {zname} can reach untrusted egress services",
                description=(
                    f"{len(entries)} server(s) in zone {zname} can reach {len({s for s in services})} egress service(s) "
                    f"({', '.join(s.upper() for s in services)}) on untrusted hosts without a blocking control."
                ),
                category="Access Control",
                perspective="red",
                base=48,
                modifiers=mods,
                affected_devices=entries + targets,
                affected_segments=[zname],
                evidence=[_path_evidence(p) for p in sorted(paths, key=lambda x: -x.risk)[:5]],
                why_it_matters=(
                    "Unrestricted outbound access lets a compromised server send stolen data to the Internet. "
                    "Attackers commonly reuse allowed services such as HTTPS and DNS for exfiltration."
                ),
                remediation=(
                    "Apply default-deny egress filtering on the perimeter firewall. Allow only the destinations and "
                    "services each server needs, log every permitted flow, and inspect outbound traffic."
                ),
                metrics={"services": services, "paths": len(paths)},
            )
        )
    return findings


def _f_management(project: Project, runs: dict[str, SimulationResult]) -> list[Finding]:
    findings: list[Finding] = []
    allowed = runs["mgmt-exposure"].allowed_paths
    grouped: dict[str, list[AttackPath]] = {}
    for p in allowed:
        grouped.setdefault(p.target_device, []).append(p)
    for dev_id, paths in sorted(grouped.items()):
        dev = project.device(dev_id)
        if dev is None:
            continue
        services = sorted({p.service for p in paths})
        entries = sorted({p.entry_device for p in paths})
        mods: list[tuple[str, int]] = []
        if any(s in ("telnet", "snmp", "vnc") for s in services):
            mods.append(("Legacy or weakly protected management service reachable", 8))
        if all(not any(st.get("mechanism") in ("firewall", "acl") for st in p.steps) for p in paths):
            mods.append(("Paths cross no firewall or ACL", 10))
        if not any(p.inspected for p in paths):
            mods.append(("Paths are not inspected", 6))
        if dev.criticality == "critical":
            mods.append(("Target is a critical asset", 8))
        elif dev.criticality == "high":
            mods.append(("Target is a high-value asset", 4))
        if all(p.monitored for p in paths):
            mods.append(("All paths are monitored by IDS", -10))
        findings.append(
            make_finding(
                "MGMT-EXPOSURE",
                dev.id,
                title=f"Management service reachable from workstations: {dev.name}",
                description=(
                    f"Workstations can reach {', '.join(s.upper() for s in services)} on {dev.name} "
                    f"({dev.kind_label.lower()}) through {len(paths)} permitted path(s)."
                ),
                category="Access Control",
                perspective="red",
                base=50,
                modifiers=mods,
                affected_devices=entries + [dev.id],
                affected_segments=[_zone_subnet_label(project, dev)],
                evidence=[_path_evidence(p) for p in sorted(paths, key=lambda x: -x.risk)[:4]],
                why_it_matters=(
                    "Management interfaces control devices and servers. If user workstations can reach them, a "
                    "compromised endpoint can attempt administrative takeover directly."
                ),
                remediation=(
                    "Restrict management services to a dedicated management network or jump host. Enforce a default-deny "
                    "policy for SSH, RDP, SNMP, Telnet and VNC from user zones, and replace Telnet and SNMPv1/v2c."
                ),
                metrics={"services": services, "paths": len(paths)},
            )
        )
    return findings


def _rule_allows_untrusted_source(project: Project, rule) -> bool:
    if rule_is_unrestricted_source(rule):
        return True
    return any(project.zone_trust(z) <= UNTRUSTED_TRUST_MAX for z in rule.src_zones)


def _f_overpermissive(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for dev in sorted(project.devices, key=lambda d: (d.name.lower(), d.id)):
        if not dev.has_policy():
            continue
        for pos, rule in enumerate(dev.rules, start=1):
            if not rule.enabled or rule.action != "allow":
                continue
            mods: list[tuple[str, int]] = []
            if rule_is_unrestricted_source(rule) and rule_is_unrestricted_dest(rule) and rule_is_any_service(rule):
                base = 62
                title = f"Any-to-any allow rule on {dev.name}: {rule.name}"
                desc = (
                    f"Rule '{rule.name}' on {dev.name} permits every source, every destination and every service."
                )
                if not rule.logging:
                    mods.append(("Rule does not log permitted traffic", 10))
                if dev.kind == "firewall" and not dev.inspection:
                    mods.append(("Firewall inspection is disabled", 6))
            elif rule_is_unrestricted_source(rule) and rule_is_any_service(rule):
                base = 54
                title = f"Unrestricted source with any service on {dev.name}: {rule.name}"
                desc = (
                    f"Rule '{rule.name}' on {dev.name} accepts traffic from any source to any service of its "
                    f"destination scope."
                )
                if not rule.logging:
                    mods.append(("Rule does not log permitted traffic", 10))
            elif _rule_allows_untrusted_source(project, rule) and any(
                s in MANAGEMENT_SERVICES for s in rule.services
            ):
                base = 48
                title = f"Management services allowed from an untrusted or any source on {dev.name}: {rule.name}"
                desc = (
                    f"Rule '{rule.name}' on {dev.name} lets untrusted or any sources reach management services "
                    f"({', '.join(s for s in rule.services if s in MANAGEMENT_SERVICES)})."
                )
                if not rule.logging:
                    mods.append(("Rule does not log permitted traffic", 8))
                if any(s in ("telnet", "snmp", "vnc") for s in rule.services):
                    mods.append(("Legacy management service permitted", 6))
            else:
                continue
            findings.append(
                make_finding(
                    "OVERPERMISSIVE-RULE",
                    f"{dev.id}:{rule.id}",
                    title=title,
                    description=desc,
                    category="Access Control",
                    perspective="both",
                    base=base,
                    modifiers=mods,
                    affected_devices=[dev.id],
                    affected_segments=[f"{dev.name} policy"],
                    evidence=[
                        f"Device {dev.name} ({dev.kind_label}), rule position {pos} of {len(dev.rules)}: "
                        f"{describe_rule(rule, project)}",
                    ],
                    why_it_matters=(
                        "Over-broad permit rules remove segmentation. One rule can open many services to many sources, "
                        "and the effective exposure is hard to see from the rule text alone."
                    ),
                    remediation=(
                        "Replace the broad permit with rules that name the required source zone or subnet, the required "
                        "destination and the exact services. Keep a default-deny policy and enable logging on every permit."
                    ),
                    metrics={"rule_id": rule.id, "rule_name": rule.name},
                )
            )
    return findings


def _f_default_allow(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for dev in sorted(project.devices, key=lambda d: (d.name.lower(), d.id)):
        if not dev.has_policy() or dev.default_action != "allow":
            continue
        mods: list[tuple[str, int]] = []
        if not dev.logging:
            mods.append(("Denied-by-default logging would be disabled", 6))
        if dev.kind == "firewall" and not dev.inspection:
            mods.append(("Firewall inspection is disabled", 8))
        base = 48 if dev.kind == "firewall" else 38
        enabled_rules = [r for r in dev.rules if r.enabled]
        findings.append(
            make_finding(
                "DEFAULT-ALLOW",
                dev.id,
                title=f"{dev.kind_label} {dev.name} uses default allow",
                description=(
                    f"{dev.name} forwards traffic that matches no rule ({len(enabled_rules)} enabled rule(s) defined). "
                    "Only explicit deny rules block traffic."
                ),
                category="Access Control",
                perspective="blue",
                base=base,
                modifiers=mods,
                affected_devices=[dev.id],
                affected_segments=[f"{dev.name} policy"],
                evidence=[
                    f"{dev.name} ({dev.kind_label}) default action: allow",
                    f"Enabled rules: {len(enabled_rules)} (allow: {sum(1 for r in enabled_rules if r.action == 'allow')}, "
                    f"deny: {sum(1 for r in enabled_rules if r.action == 'deny')})",
                ],
                why_it_matters=(
                    "With default allow, any service or path that nobody explicitly blocked is reachable. "
                    "A single missing rule silently becomes an open door."
                ),
                remediation=(
                    "Change the default action to deny and add explicit permit rules for the flows the network needs. "
                    "Enable logging so denied traffic is visible."
                ),
            )
        )
    return findings


def _f_logging(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for dev in sorted(project.devices, key=lambda d: (d.name.lower(), d.id)):
        if not dev.has_policy():
            continue
        unlogged = [r for r in dev.rules if r.enabled and r.action == "allow" and not r.logging]
        if dev.logging and not unlogged:
            continue
        mods: list[tuple[str, int]] = []
        if not dev.logging:
            mods.append(("Device logging is disabled (including default and deny events)", 12))
        if any(rule_is_unrestricted_source(r) or rule_is_any_service(r) for r in unlogged):
            mods.append(("Unlogged permit is broad (any source or any service)", 10))
        if any(any(s in MANAGEMENT_SERVICES for s in r.services) for r in unlogged):
            mods.append(("Unlogged permit covers management services", 6))
        evidence: list[str] = []
        if not dev.logging:
            evidence.append(f"{dev.name} ({dev.kind_label}): device logging is off; default-action events are not recorded.")
        for r in unlogged:
            evidence.append(f"Rule '{r.name}' logs no permitted traffic: {describe_rule(r, project)}")
        findings.append(
            make_finding(
                "INSUFFICIENT-LOGGING",
                dev.id,
                title=f"Insufficient audit logging on {dev.name}",
                description=(
                    f"{dev.name} permits traffic that is not logged "
                    f"({len(unlogged)} unlogged permit rule(s); device logging {'on' if dev.logging else 'off'})."
                ),
                category="Monitoring",
                perspective="blue",
                base=30,
                modifiers=mods,
                affected_devices=[dev.id],
                affected_segments=[f"{dev.name} policy"],
                evidence=evidence,
                why_it_matters=(
                    "Traffic that crosses a control point without a log is invisible during incident response. "
                    "Investigators cannot reconstruct which flows were allowed or blocked."
                ),
                remediation=(
                    "Enable logging on the device and on every permit rule, and forward logs to a central collector "
                    "that is outside the reach of a compromised server."
                ),
                metrics={"unlogged_rules": [r.name for r in unlogged]},
            )
        )
    return findings


def _f_unprotected_transit(project: Project, flows: list[AttackPath]) -> list[Finding]:
    grouped: dict[tuple[str, str], list[tuple[AttackPath, list[str]]]] = {}
    for p in flows:
        if not p.reachable:
            continue
        if any(st.get("mechanism") in ("firewall", "acl") for st in p.steps):
            continue
        zone_seq: list[str] = []
        for st in p.steps:
            d = project.device(st.get("device_id", ""))
            if d is None or not d.zone:
                continue
            if not zone_seq or zone_seq[-1] != d.zone:
                zone_seq.append(d.zone)
        distinct = list(dict.fromkeys(zone_seq))
        if len(distinct) < 2:
            continue
        low = min(distinct, key=lambda z: (project.zone_trust(z), project.zone_name(z)))
        high = max(distinct, key=lambda z: (project.zone_trust(z), project.zone_name(z)))
        if project.zone_trust(low) == project.zone_trust(high):
            continue
        grouped.setdefault((low, high), []).append((p, distinct))

    findings: list[Finding] = []
    for (low, high), items in sorted(grouped.items()):
        low_zone, high_zone = project.zone(low), project.zone(high)
        low_name = low_zone.name if low_zone else low
        high_name = high_zone.name if high_zone else high
        paths = sorted({p.key: p for p, _ in items}.values(), key=lambda x: -x.risk)
        gap = project.zone_trust(high) - project.zone_trust(low)
        mods: list[tuple[str, int]] = []
        if gap >= 40:
            mods.append((f"Large trust gap between zones ({gap} points)", 14))
        if any(p.service in MANAGEMENT_SERVICES or p.service in REMOTE_SERVICES for p in paths):
            mods.append(("Sensitive service reachable across the zone boundary", 8))
        if all(not p.monitored for p in paths):
            mods.append(("No IDS monitoring on these paths", 6))
        affected: list[str] = []
        for p in paths:
            for nid in p.node_ids:
                if nid not in affected:
                    affected.append(nid)
        findings.append(
            make_finding(
                "UNPROTECTED-TRANSIT",
                f"{low}|{high}",
                title=f"Zones {low_name} and {high_name} exchange traffic without a firewall",
                description=(
                    f"Reachable flows pass between zone {low_name} (trust {project.zone_trust(low)}) and zone "
                    f"{high_name} (trust {project.zone_trust(high)}) through routers or switches without a firewall "
                    f"or ACL on the path."
                ),
                category="Segmentation",
                perspective="both",
                base=44,
                modifiers=mods,
                affected_devices=affected,
                affected_segments=[low_name, high_name],
                evidence=[_path_evidence(p) for p in paths[:4]],
                why_it_matters=(
                    "Zones exist to separate trust levels. When traffic between them crosses only routing and switching, "
                    "there is no control point to filter it, inspect it or log it."
                ),
                remediation=(
                    "Route traffic between these zones through a firewall (or a router with an explicit ACL and "
                    "default deny). Permit only the required flows and enable logging."
                ),
            )
        )
    return findings


def _f_shared_l2(project: Project) -> list[Finding]:
    findings: list[Finding] = []
    for dom in l2_zone_domains(project):
        eps: list[Device] = dom["endpoints"]
        zones: list[str] = dom["zones"]
        znames = [project.zone_name(z) for z in zones]
        trusts = [project.zone_trust(z) for z in zones]
        mods: list[tuple[str, int]] = []
        gap = max(trusts) - min(trusts)
        if gap >= 40:
            mods.append((f"Large trust gap between zones ({gap} points)", 14))
        if any(d.criticality == "critical" for d in eps):
            mods.append(("Critical asset shares the domain", 10))
        elif any(d.criticality == "high" for d in eps):
            mods.append(("High-value asset shares the domain", 5))
        evidence = [
            f"{d.name} ({', '.join(i.cidr() for i in d.routed_interfaces()[:1]) or 'no IP'}) — zone {project.zone_name(d.zone)}"
            for d in eps
        ]
        findings.append(
            make_finding(
                "SHARED-L2-DOMAIN",
                f"{dom['label']}|" + ",".join(sorted(d.id for d in eps)),
                title=f"Zones share a Layer 2 broadcast domain ({dom['label']}): {', '.join(znames)}",
                description=(
                    f"Endpoints from zones {', '.join(znames)} are attached to the same Layer 2 domain ({dom['label']}). "
                    "They can reach each other without passing a router or firewall."
                ),
                category="Segmentation",
                perspective="both",
                base=46,
                modifiers=mods,
                affected_devices=[d.id for d in eps],
                affected_segments=[dom["label"]] + znames,
                evidence=evidence,
                why_it_matters=(
                    "Hosts in one broadcast domain can talk directly, regardless of zone labels. Layer 2 attacks such as "
                    "ARP spoofing and broadcast flooding also cross zone boundaries inside one VLAN."
                ),
                remediation=(
                    "Move each zone into its own VLAN (or separate switch ports with private VLANs) and route between "
                    "the VLANs through a firewall."
                ),
            )
        )
    return findings


def _f_weak_auth_and_cleartext(project: Project, flows: list[AttackPath]) -> tuple[list[Finding], list[Finding]]:
    weak_findings: list[Finding] = []
    clear_findings: list[Finding] = []
    weak_group: dict[str, list[tuple[AttackPath, Service]]] = {}
    clear_group: dict[str, list[tuple[AttackPath, Service]]] = {}
    for p in flows:
        if not p.reachable:
            continue
        dev = project.device(p.target_device)
        if dev is None:
            continue
        if project.zone_trust(dev.zone) <= UNTRUSTED_TRUST_MAX:
            continue  # untrusted anchor devices model external hosts, not managed assets
        svc = _svc_of(dev, p)
        if svc is None:
            continue
        if svc.auth in ("weak", "none"):
            weak_group.setdefault(dev.id, []).append((p, svc))
        if svc.cleartext:
            clear_group.setdefault(dev.id, []).append((p, svc))

    for dev_id, items in sorted(weak_group.items()):
        dev = project.device(dev_id)
        if dev is None:
            continue
        paths = [p for p, _ in items]
        svcs: dict[str, Service] = {}
        for _, s in items:
            svcs[f"{s.name}/{s.port}"] = s
        unique_paths = list({p.key: p for p in paths}.values())
        mods: list[tuple[str, int]] = []
        if any(s.auth == "none" for s in svcs.values()):
            mods.append(("At least one service has no authentication", 14))
        if any(p.scenario_id == "perimeter-breach" for p in unique_paths):
            mods.append(("Reachable from the untrusted zone", 12))
        if any(s.cleartext for s in svcs.values()):
            mods.append(("Credentials can cross the network in cleartext", 6))
        if all(p.monitored for p in unique_paths):
            mods.append(("All listed paths are monitored by IDS", -8))
        weak_findings.append(
            make_finding(
                "WEAK-AUTH",
                dev.id,
                title=f"Weak or missing authentication on reachable services: {dev.name}",
                description=(
                    f"{dev.name} hosts {len(svcs)} reachable service(s) with weak or missing authentication: "
                    + ", ".join(f"{s.label}/{s.port} ({s.auth})" for s in svcs.values())
                    + "."
                ),
                category="Authentication",
                perspective="both",
                base=36,
                modifiers=mods,
                affected_devices=[dev.id],
                affected_segments=sorted({_zone_subnet_label(project, dev)}),
                evidence=[
                    f"{s.label}/{s.port} auth={s.auth} · reachable via {p.entry_name} → {p.target_name} ({p.scenario_id})"
                    for p, s in sorted(items, key=lambda it: (-it[0].risk, it[1].label))[:5]
                ],
                why_it_matters=(
                    "Weak or empty authentication turns network reachability into account takeover. Credential guessing "
                    "and default passwords are the most common way into exposed services."
                ),
                remediation=(
                    "Require strong authentication (keys or MFA where possible) on every reachable service, remove "
                    "default accounts, lock out repeated failures and restrict reachability to required sources."
                ),
                metrics={"services": list(svcs.keys())},
            )
        )

    for dev_id, items in sorted(clear_group.items()):
        dev = project.device(dev_id)
        if dev is None:
            continue
        svcs: dict[str, Service] = {}
        for _, s in items:
            svcs[f"{s.name}/{s.port}"] = s
        unique_paths = list({p.key: p for p, _ in items}.values())
        mods: list[tuple[str, int]] = []
        if any(p.scenario_id == "perimeter-breach" for p in unique_paths):
            mods.append(("Reachable from the untrusted zone", 12))
        if any(s.auth in ("weak", "none") for s in svcs.values()):
            mods.append(("Authentication is weak or missing", 6))
        if all(p.monitored for p in unique_paths):
            mods.append(("All listed paths are monitored by IDS", -8))
        clear_findings.append(
            make_finding(
                "CLEARTEXT-SERVICE",
                dev.id,
                title=f"Cleartext services reachable: {dev.name}",
                description=(
                    f"{dev.name} hosts reachable services that do not protect confidentiality: "
                    + ", ".join(f"{s.label}/{s.port}" for s in svcs.values())
                    + "."
                ),
                category="Exposure",
                perspective="both",
                base=26,
                modifiers=mods,
                affected_devices=[dev.id],
                affected_segments=sorted({_zone_subnet_label(project, dev)}),
                evidence=[
                    f"{s.label}/{s.port} is cleartext · reachable via {p.entry_name} → {p.target_name} ({p.scenario_id})"
                    for p, s in sorted(items, key=lambda it: (-it[0].risk, it[1].label))[:5]
                ],
                why_it_matters=(
                    "Cleartext protocols expose credentials and data to anyone who can observe the path, including "
                    "an attacker with a foothold on a shared segment."
                ),
                remediation=(
                    "Replace cleartext protocols with encrypted alternatives (HTTPS, SSH, LDAPS, SNMPv3, DNS over TLS) "
                    "and restrict the remaining ones to management networks."
                ),
                metrics={"services": list(svcs.keys())},
            )
        )
    return weak_findings, clear_findings


def _f_monitoring(project: Project, flows: list[AttackPath]) -> list[Finding]:
    findings: list[Finding] = []
    reachable = [p for p in flows if p.reachable]
    ids_devices = [d for d in project.devices if d.kind == "ids"]
    if not ids_devices:
        mods: list[tuple[str, int]] = []
        if any(p.scenario_id == "perimeter-breach" for p in reachable):
            mods.append(("Public services are reachable from the untrusted zone", 10))
        if any(d.criticality == "critical" for d in project.devices):
            mods.append(("Critical assets are present", 8))
        return [
            make_finding(
                "NO-IDS",
                "global",
                title="No intrusion detection sensors are deployed",
                description=(
                    "The topology contains no IDS sensor, so no modelled segment has detection coverage. "
                    f"{len(reachable)} reachable attack path(s) were found without any sensor visibility."
                ),
                category="Monitoring",
                perspective="blue",
                base=44,
                modifiers=mods,
                affected_devices=[],
                affected_segments=["All segments"],
                evidence=[
                    "IDS sensors in topology: 0",
                    f"Reachable attack paths in analysis scenarios: {len(reachable)}",
                ],
                why_it_matters=(
                    "Without detection coverage, exploitation and lateral movement leave no evidence until damage is "
                    "already done. Firewall logs alone do not show activity inside a segment."
                ),
                remediation=(
                    "Place IDS sensors on the segments that carry public services, server traffic and management traffic "
                    "(connect the sensor to a mirror/SPAN port of the switch and select the monitored VLANs)."
                ),
            )
        ]

    grouped: dict[str, list[AttackPath]] = {}
    for p in reachable:
        if p.monitored:
            continue
        tdev = project.device(p.target_device)
        if tdev is None:
            continue
        grouped.setdefault(tdev.zone or "no-zone", []).append(p)
    for zone_id, paths in sorted(grouped.items()):
        targets = sorted({p.target_device for p in paths})
        mods: list[tuple[str, int]] = []
        if any(p.scenario_id == "perimeter-breach" for p in paths):
            mods.append(("Externally reachable paths are unmonitored", 10))
        crits = [project.device(t).criticality for t in targets if project.device(t)]
        if "critical" in crits:
            mods.append(("Critical asset reachable without monitoring", 10))
        elif "high" in crits:
            mods.append(("High-value asset reachable without monitoring", 5))
        if all(not p.logged for p in paths):
            mods.append(("No firewall logging on these paths either", 8))
        zname = project.zone_name(zone_id)
        findings.append(
            make_finding(
                "UNMONITORED-PATHS",
                zone_id,
                title=f"Reachable paths into {zname} have no IDS coverage",
                description=(
                    f"{len(paths)} reachable path(s) to {len(targets)} device(s) in zone {zname} pass no IDS-monitored "
                    "segment. IDS sensors are deployed elsewhere in this topology."
                ),
                category="Monitoring",
                perspective="blue",
                base=36,
                modifiers=mods,
                affected_devices=targets,
                affected_segments=[zname],
                evidence=[f"{_path_evidence(p)} · monitored: no" for p in sorted(paths, key=lambda x: -x.risk)[:4]],
                why_it_matters=(
                    "A sensor only sees the VLAN or segment it is connected to. Activity in an unmonitored zone is "
                    "invisible to detection even when other zones are covered."
                ),
                remediation=(
                    f"Attach an IDS sensor to a SPAN port on the {zname} switch and include the VLANs of this zone "
                    "in the monitored set."
                ),
            )
        )
    return findings


def generate_findings(
    project: Project, runs: dict[str, SimulationResult]
) -> list[Finding]:
    """Derive every finding from the topology and the scenario runs."""
    flows = [p for sid in runs for p in runs[sid].paths]
    findings: list[Finding] = []
    findings += _f_exposed_public(project, runs)
    findings += _f_lateral_movement(project, runs)
    findings += _f_ransomware(project, runs)
    findings += _f_exfiltration(project, runs)
    findings += _f_management(project, runs)
    findings += _f_overpermissive(project)
    findings += _f_default_allow(project)
    findings += _f_logging(project)
    findings += _f_unprotected_transit(project, flows)
    findings += _f_shared_l2(project)
    weak, clear = _f_weak_auth_and_cleartext(project, flows)
    findings += weak + clear
    findings += _f_monitoring(project, flows)
    # Deduplicate by fingerprint and sort deterministically.
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.fingerprint, f)
    return sorted(unique.values(), key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower(), f.code))


# ---------------------------------------------------------------------------
# Requirements, control validation and metrics
# ---------------------------------------------------------------------------


def evaluate_requirements(project: Project, engine: ReachabilityEngine | None = None) -> list[dict[str, Any]]:
    """Evaluate the intended (legitimate) connectivity flows of the project."""
    engine = engine or ReachabilityEngine(project)
    out: list[dict[str, Any]] = []
    for req in project.requirements:
        src = project.device(req.source)
        dst = project.device(req.destination)
        rec: dict[str, Any] = {
            "id": req.id,
            "name": req.name or f"{req.source} → {req.destination}",
            "description": req.description,
            "source": req.source,
            "destination": req.destination,
            "source_name": src.name if src else req.source,
            "destination_name": dst.name if dst else req.destination,
            "service": req.service,
            "service_label": "any service",
            "satisfied": False,
            "detail": "",
        }
        if src is None or dst is None:
            rec["detail"] = "Source or destination device is missing."
            out.append(rec)
            continue
        res: PathResult
        if req.service in (ANY_SERVICE, "any"):
            res = engine.find_path(src.id, dst.id, any_service())
        else:
            cand = [s for s in dst.services if s.enabled and s.name == req.service]
            if not cand:
                rec["detail"] = f"{dst.name} does not expose an enabled {req.service} service."
                out.append(rec)
                continue
            svc = cand[0]
            rec["service_label"] = f"{svc.label}/{svc.port}"
            res = engine.find_path(src.id, dst.id, svc)
        rec["satisfied"] = res.reachable
        rec["detail"] = describe_path(res) if res.reachable else f"Blocked: {res.blocked_reason}"
        out.append(rec)
    return out


def build_control_validation(project: Project, flows: list[AttackPath]) -> list[dict[str, Any]]:
    """Aggregate how each firewall/router control handled the simulated flows."""
    entries: dict[tuple[str, str], dict[str, Any]] = {}

    def entry(device: Device, control: str, kind: str) -> dict[str, Any]:
        key = (device.id, control)
        if key not in entries:
            rule = next((r for r in device.rules if r.name == control), None)
            entries[key] = {
                "device_id": device.id,
                "device_name": device.name,
                "kind": kind,
                "control": control,
                "allowed": 0,
                "blocked": 0,
                "logging": bool(rule.logging) if rule is not None else bool(device.logging),
            }
        return entries[key]

    for p in flows:
        for st in p.steps:
            mech = st.get("mechanism")
            if mech not in ("firewall", "acl"):
                continue
            dev = project.device(st.get("device_id", ""))
            if dev is None:
                continue
            rule_name = st.get("rule_name") or ""
            if rule_name:
                rec = entry(dev, rule_name, "rule")
            else:
                rec = entry(dev, "Default allow", "default")
            rec["allowed"] += 1
            rec["logging"] = rec["logging"] and bool(st.get("logged"))
        if not p.reachable and p.blocked_at:
            dev = project.device(p.blocked_at)
            if dev is None:
                continue
            if p.blocked_rule:
                rec = entry(dev, p.blocked_rule, "rule")
            elif any(st.get("device_id") == dev.id and st.get("mechanism") == "deny" for st in p.steps):
                rec = entry(dev, "Default deny", "default")
            else:
                continue
            rec["blocked"] += 1

    out = sorted(
        entries.values(),
        key=lambda r: (r["device_name"].lower(), -(r["blocked"] + r["allowed"]), r["control"].lower()),
    )
    return out


def _scenario_summaries(runs: dict[str, SimulationResult]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sid in ANALYSIS_SCENARIO_IDS:
        r = runs[sid]
        m = r.metrics()
        out.append(
            {
                "scenario_id": sid,
                "name": r.scenario_name,
                "category": r.category,
                "tactic": r.tactic,
                "entries": m["entries"],
                "attempts": m["attempts"],
                "reachable": m["reachable"],
                "blocked": m["blocked"],
                "alerts": m["alerts"],
                "detected": m["detected"],
                "truncated": r.truncated,
                "note": r.note,
            }
        )
    return out


def _rule_is_overpermissive(project: Project, rule) -> bool:
    if not rule.enabled or rule.action != "allow":
        return False
    if rule_is_unrestricted_source(rule) and rule_is_any_service(rule):
        return True
    if _rule_allows_untrusted_source(project, rule) and any(s in MANAGEMENT_SERVICES for s in rule.services):
        return True
    return False


def _red_metrics(project: Project, runs: dict[str, SimulationResult], flows: list[AttackPath]) -> dict[str, Any]:
    reachable = [p for p in flows if p.reachable]
    detected = [p for p in reachable if p.detected]
    perimeter = runs["perimeter-breach"]
    lateral = runs["lateral-movement"]
    return {
        "untrusted_entry_count": len(perimeter.entries),
        "public_services_reachable": len(perimeter.allowed_paths),
        "public_targets_exposed": len({p.target_device for p in perimeter.allowed_paths}),
        "perimeter_attempts": len(perimeter.paths),
        "perimeter_blocked": len(perimeter.blocked_paths),
        "lateral_paths": len(lateral.allowed_paths),
        "lateral_target_devices": len({p.target_device for p in lateral.allowed_paths}),
        "ransomware_paths": len(runs["ransomware"].allowed_paths),
        "exfil_paths": len(runs["data-exfiltration"].allowed_paths),
        "exfil_source_devices": len({p.entry_device for p in runs["data-exfiltration"].allowed_paths}),
        "mgmt_paths": len(runs["mgmt-exposure"].allowed_paths),
        "mgmt_target_devices": len({p.target_device for p in runs["mgmt-exposure"].allowed_paths}),
        "total_attack_paths": len(reachable),
        "flows_checked": len(flows),
        "detected_paths": len(detected),
        "undetected_paths": len(reachable) - len(detected),
        "detection_rate": round(len(detected) / len(reachable), 3) if reachable else 0.0,
        "workstations": sum(1 for d in project.devices if d.kind == "workstation"),
        "servers": sum(1 for d in project.devices if d.kind == "server"),
        "untrusted_zone_devices": len(project.untrusted_devices()),
    }


def _blue_metrics(
    project: Project,
    flows: list[AttackPath],
    runs: dict[str, SimulationResult],
    metrics_engine: ReachabilityEngine,
    requirements: list[dict[str, Any]],
) -> dict[str, Any]:
    policy_devs = [d for d in project.devices if d.has_policy()]
    rules = [r for d in policy_devs for r in d.rules if r.enabled]
    allow = [r for r in rules if r.action == "allow"]
    deny = [r for r in rules if r.action == "deny"]
    reachable = [p for p in flows if p.reachable]
    blocked = [p for p in flows if not p.reachable]
    monitored = [p for p in reachable if p.monitored]
    logged = [p for p in reachable if p.logged]
    detected = [p for p in reachable if p.detected]
    firewalls = [d for d in project.devices if d.kind == "firewall"]
    routers = [d for d in project.devices if d.kind == "router"]
    return {
        "zones": len(project.zones),
        "vlans_defined": len(project.vlans),
        "subnets": len(project.derived_subnets()),
        "firewalls": len(firewalls),
        "routers": len(routers),
        "switches": sum(1 for d in project.devices if d.kind == "switch"),
        "ids_sensors": len(metrics_engine.ids_sensors()),
        "monitored_domains": len(metrics_engine.monitors),
        "firewalls_default_deny": sum(1 for d in firewalls if d.default_action == "deny"),
        "firewalls_default_allow": sum(1 for d in firewalls if d.default_action == "allow"),
        "firewalls_with_inspection": sum(1 for d in firewalls if d.inspection),
        "routers_with_acl": sum(1 for d in routers if d.rules),
        "rules_total": len(rules),
        "rules_allow": len(allow),
        "rules_deny": len(deny),
        "rules_logged": sum(1 for r in rules if r.logging),
        "rules_unlogged": sum(1 for r in rules if not r.logging),
        "rules_overpermissive": sum(1 for r in rules if _rule_is_overpermissive(project, r)),
        "flows_checked": len(flows),
        "flows_allowed": len(reachable),
        "flows_blocked": len(blocked),
        "block_rate": round(len(blocked) / len(flows), 3) if flows else 0.0,
        "allowed_monitored": len(monitored),
        "allowed_logged": len(logged),
        "allowed_detected": len(detected),
        "allowed_undetected": len(reachable) - len(detected),
        "detection_rate": round(len(detected) / len(reachable), 3) if reachable else 0.0,
        "requirements_total": len(requirements),
        "requirements_satisfied": sum(1 for r in requirements if r["satisfied"]),
    }


# ---------------------------------------------------------------------------
# Analysis bundle
# ---------------------------------------------------------------------------


@dataclass
class AnalysisBundle:
    """Full analysis of one topology revision, for both perspectives."""

    generated_at: str
    revision: int
    project_id: str
    project_name: str
    findings: list[Finding]
    flows: list[AttackPath]
    scenario_summaries: list[dict[str, Any]]
    requirements: list[dict[str, Any]]
    control_validation: list[dict[str, Any]]
    red_metrics: dict[str, Any]
    blue_metrics: dict[str, Any]
    posture: dict[str, dict[str, Any]]
    scenario_events: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=lambda: list(LIMITATIONS))

    # -- perspective views -------------------------------------------------

    def findings_for(self, mode: str) -> list[Finding]:
        items = [f for f in self.findings if f.perspective in (mode, "both")]
        return sorted(items, key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower(), f.code))

    def posture_for(self, mode: str) -> tuple[int, str]:
        info = self.posture.get(mode) or {"score": 100, "grade": "A"}
        return int(info["score"]), str(info["grade"])

    def posture_breakdown(self, mode: str) -> list[str]:
        return list((self.posture.get(mode) or {}).get("breakdown", []))

    def severity_counts_for(self, mode: str) -> dict[str, int]:
        return severity_counts(self.findings_for(mode))

    def metrics_for(self, mode: str) -> dict[str, Any]:
        return dict(self.red_metrics if mode == "red" else self.blue_metrics)

    def finding(self, finding_id: str) -> Finding | None:
        for f in self.findings:
            if f.id == finding_id:
                return f
        return None

    def scenario(self, scenario_id: str) -> dict[str, Any] | None:
        for s in self.scenario_summaries:
            if s["scenario_id"] == scenario_id:
                return s
        return None

    def reachable_flows(self, scenario_id: str | None = None) -> list[AttackPath]:
        return [
            p for p in self.flows
            if p.reachable and (scenario_id is None or p.scenario_id == scenario_id)
        ]


def analyze_project(
    project: Project,
    *,
    revision: int = 0,
    max_pairs: int = 120,
) -> AnalysisBundle:
    """Run all analysis scenarios and build the full analysis bundle."""
    engine = ReachabilityEngine(project)
    runs: dict[str, SimulationResult] = {}
    for sid in ANALYSIS_SCENARIO_IDS:
        runs[sid] = run_scenario(project, sid, max_pairs=max_pairs, engine=engine)
    flows = [p for sid in ANALYSIS_SCENARIO_IDS for p in runs[sid].paths]
    findings = generate_findings(project, runs)
    requirements = evaluate_requirements(project, engine)
    controls = build_control_validation(project, flows)

    posture: dict[str, dict[str, Any]] = {}
    for mode in ("red", "blue"):
        subset = [f for f in findings if f.perspective in (mode, "both")]
        score, grade, breakdown = posture_from_findings(subset)
        posture[mode] = {"score": score, "grade": grade, "breakdown": breakdown}

    return AnalysisBundle(
        generated_at=now_iso(),
        revision=revision,
        project_id=project.id,
        project_name=project.name,
        findings=findings,
        flows=flows,
        scenario_summaries=_scenario_summaries(runs),
        requirements=requirements,
        control_validation=controls,
        red_metrics=_red_metrics(project, runs, flows),
        blue_metrics=_blue_metrics(project, flows, runs, engine, requirements),
        posture=posture,
        scenario_events={sid: [e.to_dict() for e in runs[sid].events] for sid in ANALYSIS_SCENARIO_IDS},
    )


# ---------------------------------------------------------------------------
# What-if comparison
# ---------------------------------------------------------------------------


@dataclass
class WhatIfDiff:
    mode: str
    baseline_time: str
    current_time: str
    posture_before: int
    posture_after: int
    grade_before: str
    grade_after: str
    severity_before: dict[str, int]
    severity_after: dict[str, int]
    resolved: list[Finding]
    introduced: list[Finding]
    changed: list[dict[str, Any]]
    unchanged: int
    newly_available: list[dict[str, Any]]
    no_longer_available: list[dict[str, Any]]
    broken_requirements: list[dict[str, Any]]
    restored_requirements: list[dict[str, Any]]
    satisfied_requirements: list[dict[str, Any]]
    unsatisfied_requirements: list[dict[str, Any]]

    @property
    def posture_delta(self) -> int:
        return self.posture_after - self.posture_before

    @property
    def has_changes(self) -> bool:
        return bool(
            self.resolved
            or self.introduced
            or self.changed
            or self.newly_available
            or self.no_longer_available
            or self.broken_requirements
            or self.restored_requirements
        )

    def summary_counts(self) -> dict[str, int]:
        return {
            "resolved": len(self.resolved),
            "introduced": len(self.introduced),
            "changed": len(self.changed),
            "unchanged": self.unchanged,
            "newly_available": len(self.newly_available),
            "no_longer_available": len(self.no_longer_available),
            "broken_requirements": len(self.broken_requirements),
            "restored_requirements": len(self.restored_requirements),
        }


def _flow_diff_dict(path: AttackPath) -> dict[str, Any]:
    return {
        "key": path.key,
        "scenario_id": path.scenario_id,
        "scenario_name": SCENARIO_BY_ID[path.scenario_id].name if path.scenario_id in SCENARIO_BY_ID else path.scenario_id,
        "entry_device": path.entry_device,
        "entry_name": path.entry_name,
        "target_device": path.target_device,
        "target_name": path.target_name,
        "service": path.service,
        "service_label": path.service_label,
        "port": path.port,
        "exposure": path.exposure,
        "risk": path.risk,
        "path": f"{path.entry_name} → … → {path.target_name} ({path.service_label}/{path.port})",
        "blocked_reason": path.blocked_reason,
    }


def compare_bundles(baseline: AnalysisBundle, current: AnalysisBundle, mode: str) -> WhatIfDiff:
    """Compare a baseline analysis with the current one from one perspective."""
    base_findings = {f.fingerprint: f for f in baseline.findings_for(mode)}
    curr_findings = {f.fingerprint: f for f in current.findings_for(mode)}
    resolved = [base_findings[k] for k in base_findings if k not in curr_findings]
    introduced = [curr_findings[k] for k in curr_findings if k not in base_findings]
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for fp, bf in base_findings.items():
        cf = curr_findings.get(fp)
        if cf is None:
            continue
        if cf.risk_score != bf.risk_score or cf.severity != bf.severity:
            changed.append(
                {
                    "fingerprint": fp,
                    "title": cf.title,
                    "code": cf.code,
                    "finding": cf,
                    "before_score": bf.risk_score,
                    "after_score": cf.risk_score,
                    "delta": cf.risk_score - bf.risk_score,
                    "before_severity": bf.severity,
                    "after_severity": cf.severity,
                }
            )
        else:
            unchanged += 1
    resolved.sort(key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower()))
    introduced.sort(key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower()))
    changed.sort(key=lambda c: (c["delta"], c["title"].lower()))

    base_flows = {p.key: p for p in baseline.flows}
    curr_flows = {p.key: p for p in current.flows}
    newly = [
        _flow_diff_dict(p)
        for k, p in curr_flows.items()
        if p.reachable and (k not in base_flows or not base_flows[k].reachable)
    ]
    gone = [
        _flow_diff_dict(p)
        for k, p in base_flows.items()
        if p.reachable and (k not in curr_flows or not curr_flows[k].reachable)
    ]
    newly.sort(key=lambda d: (-d["risk"], d["scenario_id"], d["entry_name"], d["target_name"], d["service"]))
    gone.sort(key=lambda d: (-d["risk"], d["scenario_id"], d["entry_name"], d["target_name"], d["service"]))

    base_req = {r["id"]: r for r in baseline.requirements}
    curr_req = {r["id"]: r for r in current.requirements}
    common = [rid for rid in curr_req if rid in base_req]
    broken = [curr_req[rid] for rid in common if base_req[rid]["satisfied"] and not curr_req[rid]["satisfied"]]
    restored = [curr_req[rid] for rid in common if not base_req[rid]["satisfied"] and curr_req[rid]["satisfied"]]

    score_before, grade_before = baseline.posture_for(mode)
    score_after, grade_after = current.posture_for(mode)
    return WhatIfDiff(
        mode=mode,
        baseline_time=baseline.generated_at,
        current_time=current.generated_at,
        posture_before=score_before,
        posture_after=score_after,
        grade_before=grade_before,
        grade_after=grade_after,
        severity_before=baseline.severity_counts_for(mode),
        severity_after=current.severity_counts_for(mode),
        resolved=resolved,
        introduced=introduced,
        changed=changed,
        unchanged=unchanged,
        newly_available=newly,
        no_longer_available=gone,
        broken_requirements=broken,
        restored_requirements=restored,
        satisfied_requirements=[r for r in current.requirements if r["satisfied"]],
        unsatisfied_requirements=[r for r in current.requirements if not r["satisfied"]],
    )
