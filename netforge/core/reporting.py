"""Report generation and export (JSON and self-contained HTML).

A report is a plain dictionary.  The HTML renderer produces a self-contained
document with inline CSS (no external assets), suitable for archiving,
printing or sharing.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Iterable

from .analysis import AnalysisBundle, describe_attack_path
from .findings import SEVERITY_COLORS, SEVERITY_ORDER, severity_counts, severity_rank
from .models import APP_NAME, APP_VERSION, DEVICE_KINDS, Project, now_iso
from .simulation import format_offset

REPORT_SCHEMA = 1

_SCOPE_LABELS = {"combined": "Combined (Red + Blue)", "red": "Red Team", "blue": "Blue Team"}


# ---------------------------------------------------------------------------
# Report data
# ---------------------------------------------------------------------------


def _findings_for_scope(bundle: AnalysisBundle, scope: str):
    if scope in ("red", "blue"):
        return bundle.findings_for(scope)
    merged: dict[str, Any] = {}
    for mode in ("red", "blue"):
        for f in bundle.findings_for(mode):
            merged.setdefault(f.fingerprint, f)
    return sorted(merged.values(), key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower(), f.code))


def _iface_summary(iface) -> str:
    if iface.mode == "routed":
        return f"{iface.name}: {iface.cidr() or 'no IP'}"
    if iface.mode == "access":
        return f"{iface.name}: access VLAN {iface.vlan}"
    vlans = ", ".join(str(v) for v in iface.trunk_vlans) or "none"
    return f"{iface.name}: trunk VLANs {vlans}"


def _device_names(project: Project, device_ids: Iterable[str]) -> list[str]:
    out: list[str] = []
    for did in device_ids:
        dev = project.device(did)
        out.append(dev.name if dev is not None else str(did))
    return out


def _nat_summary(rule) -> str:
    state = "" if rule.enabled else " (disabled)"
    match = rule.match or "any"
    if rule.kind == "dnat":
        target = rule.translate_to or "?"
        text = f"DNAT {rule.name}: {match} → {target}"
    else:
        target = rule.translate_to or "egress IP"
        text = f"SNAT {rule.name}: {match} → {target}"
    if rule.interface:
        text += f" via {rule.interface}"
    return text + state


def build_report(project: Project, bundle: AnalysisBundle, scope: str = "combined") -> dict[str, Any]:
    """Assemble a complete report dictionary from the project and its analysis."""
    if scope not in ("combined", "red", "blue"):
        scope = "combined"
    findings = _findings_for_scope(bundle, scope)
    counts = severity_counts(findings)
    top = sorted(findings, key=lambda f: (severity_rank(f.severity), -f.risk_score, f.title.lower()))[:5]

    zones = []
    for z in project.zones:
        zones.append(
            {
                "id": z.id,
                "name": z.name,
                "trust": z.trust,
                "description": z.description,
                "devices": len(project.zone_devices(z.id)),
            }
        )
    devices = []
    for d in sorted(project.devices, key=lambda x: (x.name.lower(), x.id)):
        devices.append(
            {
                "id": d.id,
                "name": d.name,
                "kind": d.kind,
                "kind_label": DEVICE_KINDS.get(d.kind, {}).get("label", d.kind),
                "zone": project.zone_name(d.zone),
                "zone_id": d.zone,
                "criticality": d.criticality,
                "interfaces": [_iface_summary(i) for i in d.interfaces],
                "services": [
                    {
                        "name": s.name,
                        "label": s.label,
                        "port": s.port,
                        "protocol": s.protocol,
                        "exposure": s.exposure,
                        "auth": s.auth,
                        "encrypted": s.encrypted and not s.cleartext,
                        "enabled": s.enabled,
                    }
                    for s in d.services
                ],
                "rules": len(d.rules),
                "nat_rules": [_nat_summary(nr) for nr in d.nat_rules],
                "default_action": d.default_action if d.has_policy() else "",
                "logging": d.logging,
                "inspection": d.inspection,
                "stateful": bool(d.stateful) if d.kind == "firewall" else None,
            }
        )
    links = []
    for ln in project.links:
        a, b = project.device(ln.a_device), project.device(ln.b_device)
        links.append(
            {
                "id": ln.id,
                "a": f"{a.name if a else ln.a_device}:{ln.a_iface}",
                "b": f"{b.name if b else ln.b_device}:{ln.b_iface}",
                "label": ln.label,
                "enabled": ln.enabled,
            }
        )

    simulations = []
    for summary in bundle.scenario_summaries:
        sid = summary["scenario_id"]
        flows = [p for p in bundle.flows if p.scenario_id == sid]
        allowed = sorted([p for p in flows if p.reachable], key=lambda p: (-p.risk, p.entry_name, p.target_name, p.service))
        blocked = [p for p in flows if not p.reachable]
        blocked_by: dict[tuple[str, str], int] = {}
        for p in blocked:
            key = (p.blocked_at_name or "No device", p.blocked_rule or p.blocked_reason or "No path")
            blocked_by[key] = blocked_by.get(key, 0) + 1
        events = list(bundle.scenario_events.get(sid, []))
        simulations.append(
            {
                "scenario_id": sid,
                "name": summary["name"],
                "category": summary["category"],
                "tactic": summary["tactic"],
                "entries": summary["entries"],
                "attempts": summary["attempts"],
                "reachable": summary["reachable"],
                "blocked": summary["blocked"],
                "alerts": summary["alerts"],
                "detected": summary["detected"],
                "truncated": summary["truncated"],
                "note": summary["note"],
                "allowed_paths": [
                    {
                        "entry": p.entry_name,
                        "target": p.target_name,
                        "service": p.service_label,
                        "port": p.port,
                        "protocol": p.protocol,
                        "dst_ip": p.dst_ip,
                        "risk": p.risk,
                        "inspected": p.inspected,
                        "monitored": p.monitored,
                        "logged": p.logged,
                        "path": describe_attack_path(p),
                    }
                    for p in allowed
                ],
                "blocked_summary": [
                    {"device": dev, "control": ctrl, "count": count}
                    for (dev, ctrl), count in sorted(blocked_by.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
                ],
                "events": events,
                "events_truncated": len(events) > 60,
                "events_preview": events[:60],
            }
        )

    plan = []
    for idx, f in enumerate(
        sorted(findings, key=lambda x: (severity_rank(x.severity), -x.risk_score, x.title.lower())), start=1
    ):
        plan.append(
            {
                "priority": idx,
                "finding_id": f.id,
                "title": f.title,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "category": f.category,
                "remediation": f.remediation,
            }
        )

    posture = {}
    for mode in ("red", "blue"):
        score, grade = bundle.posture_for(mode)
        posture[mode] = {"score": score, "grade": grade}

    report: dict[str, Any] = {
        "report": {
            "tool": APP_NAME,
            "version": APP_VERSION,
            "schema": REPORT_SCHEMA,
            "generated_at": bundle.generated_at,
            "scope": scope,
            "scope_label": _SCOPE_LABELS[scope],
        },
        "project": {
            "id": project.id,
            "name": project.name,
            "description": project.description,
            "updated_at": project.updated_at,
        },
        "summary": {
            "posture": posture,
            "findings_total": len(findings),
            "severity_counts": counts,
            "severity_counts_by_mode": {
                "red": bundle.severity_counts_for("red"),
                "blue": bundle.severity_counts_for("blue"),
            },
            "top_findings": [
                {"id": f.id, "title": f.title, "severity": f.severity, "risk_score": f.risk_score}
                for f in top
            ],
            "devices": len(project.devices),
            "links": len(project.links),
            "zones": len(project.zones),
            "vlans": len(project.vlans),
            "subnets": len(project.derived_subnets()),
            "services": sum(len(d.enabled_services()) for d in project.devices),
            "metrics": {"red": bundle.red_metrics, "blue": bundle.blue_metrics},
        },
        "topology": {
            "zones": zones,
            "devices": devices,
            "links": links,
            "vlans": [v.to_dict() for v in project.vlans],
            "subnets": project.derived_subnets(),
        },
        "findings": [
            {**f.to_dict(), "affected_device_names": _device_names(project, f.affected_devices)}
            for f in findings
        ],
        "simulations": simulations,
        "control_validation": bundle.control_validation,
        "requirements": bundle.requirements,
        "remediation_plan": plan,
        "limitations": list(bundle.limitations),
    }
    return report


def report_to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------

_CSS = """
body { margin:0; padding:0; background:#F4F1EA; color:#1B1B1D;
       font-family:"Inter","Noto Sans","DejaVu Sans",Arial,Helvetica,sans-serif; font-size:13px; line-height:1.55; }
.page { max-width:960px; margin:0 auto; padding:40px 44px 64px 44px; background:#FCFBF8; }
.kicker { font-size:10px; letter-spacing:3px; text-transform:uppercase; color:#8F7534; font-weight:700; }
.brand { font-size:11px; letter-spacing:5px; text-transform:uppercase; color:#6E6C66; }
h1 { font-size:28px; font-weight:600; margin:8px 0 4px 0; letter-spacing:-0.3px; color:#111113; }
h2 { font-size:17px; font-weight:600; margin:38px 0 6px 0; padding-top:14px; border-top:1px solid #1B1B1D; color:#111113; }
h3 { font-size:14px; font-weight:600; margin:16px 0 4px 0; color:#111113; }
p { margin:6px 0; }
.sub { color:#66645F; font-size:12px; }
.mono { font-family:"JetBrains Mono","DejaVu Sans Mono",monospace; font-size:11px; }
.rule { height:2px; background:#C8A24A; margin:14px 0 0 0; width:64px; }
.lead { font-size:14px; color:#2A2A2C; margin:10px 0 0 0; }
table.layout { width:100%; border-collapse:collapse; }
table.layout td { vertical-align:top; padding:0; }
table.data { width:100%; border-collapse:collapse; margin:8px 0 14px 0; }
table.data th { text-align:left; font-size:10px; letter-spacing:1.2px; text-transform:uppercase; color:#6E6C66;
                border-bottom:1px solid #1B1B1D; padding:6px 10px 6px 0; font-weight:700; }
table.data td { border-bottom:1px solid #DDD8CC; padding:7px 10px 7px 0; vertical-align:top; }
table.data td.num, table.data th.num { text-align:right; padding-right:0; }
.card { background:#F4F1EA; border:1px solid #DDD8CC; padding:14px 16px; }
.card .big { font-size:34px; font-weight:600; color:#111113; line-height:1.1; }
.card .lbl { font-size:10px; letter-spacing:2px; text-transform:uppercase; color:#6E6C66; font-weight:700; }
.sev { display:inline-block; padding:1px 7px; font-size:10px; font-weight:700; letter-spacing:1.2px;
       text-transform:uppercase; color:#FFFFFF; }
.pill { display:inline-block; padding:1px 7px; font-size:10px; letter-spacing:1px; text-transform:uppercase;
        border:1px solid #BDB7A8; color:#4A4844; }
.lbl { font-size:10px; letter-spacing:2px; text-transform:uppercase; color:#6E6C66; font-weight:700; margin-top:12px; }
.finding { border:1px solid #DDD8CC; border-left:3px solid #C8A24A; background:#FFFFFF; padding:16px 18px; margin:14px 0 0 0; }
.finding h3 { margin:8px 0 2px 0; font-size:15px; }
.score { font-family:"JetBrains Mono","DejaVu Sans Mono",monospace; font-size:11px; color:#4A4844; }
.remedy { background:#F4F1EA; border:1px solid #DDD8CC; padding:10px 12px; margin-top:12px; }
ul { margin:4px 0 6px 18px; padding:0; }
li { margin:2px 0; }
.bar { height:10px; background:#E6E1D5; }
.bar span { display:block; height:10px; }
.small { font-size:12px; color:#4A4844; }
.footer { margin-top:44px; padding-top:12px; border-top:1px solid #1B1B1D; color:#6E6C66; font-size:11px; }
.ok { color:#3F6B45; font-weight:700; }
.bad { color:#A33B31; font-weight:700; }
.pagebreak { page-break-before: always; }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _sev_chip(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#8A8A8F")
    return f'<span class="sev" style="background:{color}">{_esc(severity.upper())}</span>'


def _table(headers: list[tuple[str, bool]], rows: Iterable[list[str]]) -> str:
    head = "".join(f'<th{" class=\"num\"" if num else ""}>{_esc(h)}</th>' for h, num in headers)
    body_rows = []
    for row in rows:
        cells = "".join(
            f'<td{" class=\"num\"" if headers[i][1] else ""}>{cell}</td>' for i, cell in enumerate(row)
        )
        body_rows.append(f"<tr>{cells}</tr>")
    if not body_rows:
        return '<p class="sub">No entries.</p>'
    return f'<table class="data"><tr>{head}</tr>{"".join(body_rows)}</table>'


def _html_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    counts = s["severity_counts"]
    posture = s["posture"]
    parts = []
    total = s["findings_total"]
    if total:
        dist = ", ".join(f"{counts.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER if counts.get(sev, 0))
        parts.append(
            f"The analysis identified <b>{total}</b> finding(s): {_esc(dist)}. "
            f"Red Team posture is <b>{posture['red']['score']}/100</b> (grade {posture['red']['grade']}); "
            f"Blue Team posture is <b>{posture['blue']['score']}/100</b> (grade {posture['blue']['grade']})."
        )
    else:
        parts.append(
            f"No findings were generated for this topology. Posture scores: Red {posture['red']['score']}/100, "
            f"Blue {posture['blue']['score']}/100."
        )
    metrics = s["metrics"]
    red = metrics.get("red", {})
    blue = metrics.get("blue", {})
    parts.append(
        f"The model contains {s['devices']} device(s), {s['links']} link(s), {s['zones']} zone(s) and {s['services']} "
        f"enabled service(s). The analysis checked {red.get('flows_checked', 0)} simulated flow(s): "
        f"{red.get('total_attack_paths', 0)} succeeded and {blue.get('flows_blocked', 0)} were blocked. "
        f"{blue.get('ids_sensors', 0)} IDS sensor(s) monitor {blue.get('monitored_domains', 0)} Layer 2 domain(s)."
    )
    return " ".join(parts)


def _html_finding(f: dict[str, Any]) -> str:
    counts = ""
    if f.get("affected_devices"):
        counts = f'<div><span class="lbl">Affected devices</span><br class="x">{_esc(", ".join(f["affected_devices"]))}</div>'
    dev_names = f.get("metrics", {}).get("_device_names")
    affected = f.get("affected_device_names") or dev_names or f.get("affected_devices", [])
    evidence = "".join(f"<li>{_esc(e)}</li>" for e in f.get("evidence", []))
    breakdown = "".join(f"<li>{_esc(b)}</li>" for b in f.get("score_breakdown", []))
    segments = ", ".join(f.get("affected_segments", []))
    return f"""
<div class="finding">
  <table class="layout"><tr>
    <td>{_sev_chip(f['severity'])} &nbsp;<span class="score">RISK {int(f['risk_score'])}/100</span>
        &nbsp;<span class="pill">{_esc(f['category'])}</span>
        &nbsp;<span class="pill">{_esc(f['perspective'])}</span></td>
    <td align="right" class="mono">{_esc(f['id'])}</td>
  </tr></table>
  <h3>{_esc(f['title'])}</h3>
  <p>{_esc(f['description'])}</p>
  <div class="lbl">Why it matters</div>
  <p>{_esc(f['why_it_matters'])}</p>
  <div class="lbl">Affected</div>
  <p>{_esc(", ".join(str(a) for a in affected))}{(" · " + _esc(segments)) if segments else ""}</p>
  <div class="lbl">Evidence from the model and simulation</div>
  <ul>{evidence}</ul>
  <div class="lbl">Risk scoring</div>
  <ul class="small">{breakdown}</ul>
  <div class="remedy"><span class="lbl">Recommended remediation</span><br>{_esc(f['remediation'])}</div>
</div>"""


def report_to_html(report: dict[str, Any]) -> str:
    """Render a report dictionary as a self-contained HTML document."""
    proj = report["project"]
    rmeta = report["report"]
    s = report["summary"]
    counts = s["severity_counts"]
    posture = s["posture"]
    total_findings = max(1, s["findings_total"])

    # Severity distribution bar + table.
    bar = ""
    dist_rows = []
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        pct = int(round(100 * n / total_findings)) if s["findings_total"] else 0
        color = SEVERITY_COLORS.get(sev, "#8A8A8F")
        bar += f'<span style="width:{pct}%;background:{color}"></span>' if n else ""
        dist_rows.append([_sev_chip(sev), str(n), f"{pct}%"])
    severity_bar = f'<div class="bar">{bar}</div>' if s["findings_total"] else '<p class="sub">No findings.</p>'

    # Topology tables.
    zone_rows = [
        [_esc(z["name"]), str(z["trust"]), str(z["devices"]), _esc(z["description"])]
        for z in report["topology"]["zones"]
    ]
    def _device_nat_text(d: dict[str, Any]) -> str:
        parts: list[str] = []
        if d.get("stateful") is not None:
            parts.append("stateful" if d["stateful"] else "stateless")
        parts.extend(d.get("nat_rules", []))
        return "; ".join(parts) or "—"

    dev_rows = []
    for d in report["topology"]["devices"]:
        svcs = ", ".join(
            f"{s_['label']}/{s_['port']} ({s_['protocol']}, {s_['exposure']}, auth {s_['auth']})"
            for s_ in d["services"]
        ) or "—"
        dev_rows.append(
            [
                f"<b>{_esc(d['name'])}</b><br><span class='sub mono'>{_esc(d['id'])}</span>",
                _esc(d["kind_label"]),
                _esc(d["zone"]),
                _esc(d["criticality"]),
                _esc("; ".join(d["interfaces"]) or "—"),
                _esc(svcs),
                _esc(_device_nat_text(d)),
            ]
        )
    link_rows = [[_esc(ln["a"]), _esc(ln["b"]), _esc(ln["label"] or "—")] for ln in report["topology"]["links"]]
    vlan_rows = [
        [str(v["vid"]), _esc(v["name"]), _esc(v.get("cidr") or "—"), _esc(v.get("zone") or "—")]
        for v in report["topology"]["vlans"]
    ]
    subnet_rows = [
        [_esc(sn["cidr"]), _esc(sn["name"] or "—"), _esc(str(sn["vlan"]) if sn["vlan"] is not None else "—"),
         _esc(sn["zone"]), _esc(", ".join(sn["devices"]) or "—")]
        for sn in report["topology"]["subnets"]
    ]

    # Findings HTML, with affected device names resolved.
    device_names = {d["id"]: d["name"] for d in report["topology"]["devices"]}
    findings_html = ""
    for f in report["findings"]:
        ff = dict(f)
        ff["affected_device_names"] = [device_names.get(i, i) for i in f.get("affected_devices", [])]
        findings_html += _html_finding(ff)
    if not findings_html:
        findings_html = '<p class="sub">No findings were generated. The modelled configuration meets every check in this version.</p>'

    # Remediation plan.
    plan_rows = [
        [str(p["priority"]), _sev_chip(p["severity"]), _esc(p["title"]), str(p["risk_score"]), _esc(p["remediation"])]
        for p in report["remediation_plan"]
    ]

    # Simulations.
    sims_html = ""
    for sim in report["simulations"]:
        head = (
            f"<h3>{_esc(sim['name'])} &nbsp;<span class='pill'>{_esc(sim['tactic'])}</span></h3>"
            f"<p class='sub'>{_esc(sim['entries'])} entr(ies) · {sim['attempts']} attempt(s) · "
            f"{sim['reachable']} reached · {sim['blocked']} blocked · {sim['alerts']} alert(s)</p>"
        )
        if sim.get("note"):
            head += f"<p class='sub'>{_esc(sim['note'])}</p>"
        allowed_rows = [
            [
                _esc(p["entry"]),
                _esc(f"{p['target']} ({p['service']}/{p['port']})"),
                f"<span class='mono'>{_esc(p['path'])}</span>",
                ("inspected " if p["inspected"] else "") + ("monitored " if p["monitored"] else "") + ("logged" if p["logged"] else ""),
                str(p["risk"]),
            ]
            for p in sim["allowed_paths"][:25]
        ]
        allowed_html = (
            _table(
                [("Entry", False), ("Target service", False), ("Modelled path", False), ("Detection", False), ("Risk", True)],
                allowed_rows,
            )
            if allowed_rows
            else '<p class="sub">No flow succeeded in this scenario.</p>'
        )
        if len(sim["allowed_paths"]) > 25:
            allowed_html += f"<p class='sub'>… and {len(sim['allowed_paths']) - 25} more successful flow(s) (see JSON export).</p>"
        blocked_rows = [
            [_esc(b["device"]), _esc(b["control"]), str(b["count"])] for b in sim["blocked_summary"]
        ]
        blocked_html = (
            _table([("Blocked at", False), ("Control / reason", False), ("Flows", True)], blocked_rows)
            if blocked_rows
            else '<p class="sub">No flow was blocked in this scenario.</p>'
        )
        events_rows = [
            [
                _esc(format_offset(int(e.get("offset", 0)))),
                _esc(str(e.get("type", ""))),
                _esc(str(e.get("device_name", ""))),
                _esc(str(e.get("message", ""))),
            ]
            for e in sim["events_preview"][:18]
        ]
        events_html = (
            _table([("Time", False), ("Type", False), ("Device", False), ("Synthetic event", False)], events_rows)
            if events_rows
            else ""
        )
        sims_html += f'<div class="finding">{head}<div class="lbl">Successful paths</div>{allowed_html}<div class="lbl">Blocked flows</div>{blocked_html}{("<div class=\"lbl\">Synthetic events (preview)</div>" + events_html) if events_html else ""}</div>'

    controls_rows = [
        [
            _esc(c["device_name"]),
            _esc(c["control"]),
            _esc(c["kind"]),
            str(c["allowed"]),
            str(c["blocked"]),
            '<span class="ok">on</span>' if c["logging"] else '<span class="bad">off</span>',
        ]
        for c in report["control_validation"]
    ]
    controls_html = (
        _table(
            [("Device", False), ("Control", False), ("Type", False), ("Allowed", True), ("Blocked", True), ("Logging", False)],
            controls_rows,
        )
        if controls_rows
        else '<p class="sub">No policy devices are modelled.</p>'
    )
    req_rows = [
        [
            _esc(r["name"]),
            _esc(f"{r['source_name']} → {r['destination_name']} ({r.get('service_label', r['service'])})"),
            '<span class="ok">SATISFIED</span>' if r["satisfied"] else '<span class="bad">BLOCKED</span>',
            _esc(r["detail"]),
        ]
        for r in report["requirements"]
    ]
    req_html = (
        _table([("Requirement", False), ("Flow", False), ("Status", False), ("Evidence", False)], req_rows)
        if req_rows
        else '<p class="sub">No connectivity requirements are defined for this project.</p>'
    )

    top_rows = [
        [_sev_chip(t["severity"]), _esc(t["title"]), f"{t['risk_score']}"]
        for t in s["top_findings"]
    ]
    top_html = _table([("Severity", False), ("Finding", False), ("Risk", True)], top_rows) if top_rows else ""

    limitations_html = "".join(f"<li>{_esc(x)}</li>" for x in report["limitations"])
    generated = _esc(rmeta["generated_at"].replace("T", " ").replace("+00:00", " UTC"))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(APP_NAME)} Report — {_esc(proj['name'])}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="page">
  <div class="brand">{_esc(APP_NAME)} · Network Security Assessment</div>
  <div class="kicker">Security posture report · {_esc(rmeta['scope_label'])}</div>
  <h1>{_esc(proj['name'])}</h1>
  <div class="sub">{_esc(proj['description'])}</div>
  <div class="sub">Generated {generated} · {_esc(APP_NAME)} {_esc(rmeta['version'])}</div>
  <div class="rule"></div>

  <h2>Executive Summary</h2>
  <p class="lead">{_html_summary(report)}</p>
  <table class="layout" style="margin-top:12px"><tr>
    <td style="width:33%"><div class="card"><div class="lbl">Red Team posture</div><div class="big">{posture['red']['score']}<span style="font-size:14px;color:#6E6C66"> / 100</span></div><div class="sub">Grade {_esc(posture['red']['grade'])} · exposure and reachability</div></div></td>
    <td style="width:2%"></td>
    <td style="width:33%"><div class="card"><div class="lbl">Blue Team posture</div><div class="big">{posture['blue']['score']}<span style="font-size:14px;color:#6E6C66"> / 100</span></div><div class="sub">Grade {_esc(posture['blue']['grade'])} · controls and monitoring</div></div></td>
    <td style="width:2%"></td>
    <td style="width:30%"><div class="card"><div class="lbl">Findings in this report</div><div class="big">{s['findings_total']}</div><div class="sub">{_esc(", ".join(f"{counts.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER if counts.get(sev, 0)) or "none")}</div></div></td>
  </tr></table>

  <h2>Severity Distribution</h2>
  {severity_bar}
  {_table([("Severity", False), ("Findings", True), ("Share", True)], dist_rows) if s['findings_total'] else '<p class="sub">No findings to distribute.</p>'}
  {top_html}

  <h2>Topology Inventory</h2>
  <p class="sub">{s['zones']} zone(s) · {s['devices']} device(s) · {s['links']} link(s) · {s['vlans']} VLAN record(s) · {s['subnets']} subnet(s) · {s['services']} enabled service(s)</p>
  <h3>Zones</h3>
  {_table([("Zone", False), ("Trust", True), ("Devices", True), ("Description", False)], zone_rows)}
  <h3>Devices</h3>
  {_table([("Device", False), ("Kind", False), ("Zone", False), ("Criticality", False), ("Interfaces", False), ("Services", False), ("NAT / state", False)], dev_rows)}
  <h3>Links</h3>
  {_table([("Endpoint A", False), ("Endpoint B", False), ("Label", False)], link_rows)}
  <h3>VLANs and Subnets</h3>
  {_table([("VLAN", True), ("Name", False), ("Subnet", False), ("Zone", False)], vlan_rows) if vlan_rows else '<p class="sub">No VLAN records.</p>'}
  {_table([("Subnet", False), ("Name", False), ("VLAN", True), ("Zone", False), ("Routed interfaces", False)], subnet_rows) if subnet_rows else '<p class="sub">No subnets.</p>'}

  <h2 class="pagebreak">Findings</h2>
  {findings_html}

  <h2 class="pagebreak">Remediation Plan</h2>
  <p class="sub">Ordered by severity and risk score. Each item references a finding in this report.</p>
  {_table([("#", True), ("Severity", False), ("Finding", False), ("Risk", True), ("Recommended remediation", False)], plan_rows) if plan_rows else '<p class="sub">No remediation is required for the current findings.</p>'}

  <h2>Simulation Results</h2>
  <p class="sub">All scenarios are non-destructive and run against the abstract network model. Events are synthetic.</p>
  {sims_html if sims_html else '<p class="sub">No simulation scenarios were run.</p>'}

  <h2>Control Validation</h2>
  <p class="sub">How each firewall or router ACL treated the simulated flows (allowed, blocked, logged).</p>
  {controls_html}

  <h2>Legitimate Connectivity Requirements</h2>
  <p class="sub">Intended business flows and whether the modelled configuration still permits them.</p>
  {req_html}

  <h2>Limitations</h2>
  <ul class="small">{limitations_html}</ul>

  <div class="footer">
    {_esc(APP_NAME)} {_esc(rmeta['version'])} · {_esc(APP_NAME)} evaluates an abstract model and never sends traffic to real networks.
    Findings and scores are derived only from the modelled topology, policies and simulation output.
  </div>
</div>
</body>
</html>
"""


def _preview_when(value: Any) -> str:
    text = str(value or "").strip()
    if text.endswith("+00:00"):
        text = text[:-6] + " UTC"
    # Replace only the ISO date/time separator, not the T in "UTC".
    return text.replace("T", " ", 1)


def _preview_chip(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#8A8A8F")
    return f'<span style="background-color:{color}; color:#FFFFFF; font-size:9px; font-weight:bold;">&nbsp;{_esc(severity.upper())}&nbsp;</span>'


def report_to_preview_html(report: dict[str, Any]) -> str:
    """Render a compact preview of a report for Qt rich-text widgets.

    The exported report (``report_to_html``) uses modern CSS for web browsers.  This
    variant sticks to the HTML subset understood by ``QTextDocument`` (tables with
    ``cellpadding``/``bgcolor`` and inline span styles), so the in-app preview stays
    readable without changing the exported document.
    """
    proj = report["project"]
    rmeta = report["report"]
    s = report["summary"]
    counts = s["severity_counts"]
    posture = s["posture"]
    metrics = s.get("metrics", {})
    red_m = metrics.get("red", {})
    blue_m = metrics.get("blue", {})
    ink, soft, grey, gold = "#1B1B1D", "#55524C", "#77746D", "#8F7534"
    paper, panel = "#F4F1E9", "#FBFAF6"
    total = int(s["findings_total"])

    out: list[str] = []
    add = out.append
    add(f'<table width="100%" cellspacing="0" cellpadding="24" bgcolor="{paper}" border="0"><tr><td>')

    def label(text: str) -> str:
        return f'<span style="color:{gold}; font-size:9px; font-weight:bold;">{_esc(text.upper())}</span>'

    def section(title: str) -> None:
        add(f'<p><span style="color:{ink}; font-size:15px; font-weight:bold;">{_esc(title)}</span></p>')

    def small(text_html: str) -> None:
        add(f'<p><span style="color:{grey}; font-size:11px;">{text_html}</span></p>')

    def body(text_html: str) -> None:
        add(f'<p><span style="color:{soft}; font-size:12px;">{text_html}</span></p>')

    def table(headers: list[str], rows: list[list[str]], right: tuple[int, ...] = ()) -> None:
        add('<table width="100%" cellspacing="0" cellpadding="5" border="0">')
        cells = "".join(
            f'<td align="{"right" if i in right else "left"}">{label(h)}</td>' for i, h in enumerate(headers)
        )
        add(f'<tr bgcolor="#E9E4D8">{cells}</tr>')
        for row in rows:
            cells = "".join(
                f'<td align="{"right" if i in right else "left"}"><span style="color:{ink}; font-size:11px;">{cell}</span></td>'
                for i, cell in enumerate(row)
            )
            add(f'<tr>{cells}</tr>')
        add("</table>")

    # -- title block -------------------------------------------------------
    add(f'<p>{label(APP_NAME + " · Network Security Assessment")}<br>'
        f'{label("Security posture report · " + str(rmeta.get("scope_label", "")))}</p>')
    add(f'<p><span style="color:{ink}; font-size:23px; font-weight:bold;">{_esc(proj["name"])}</span></p>')
    if proj.get("description"):
        body(_esc(proj["description"]))
    small(f'Generated {_esc(_preview_when(rmeta.get("generated_at", "")))} · {_esc(APP_NAME)} {_esc(str(rmeta.get("version", "")))}')

    # -- executive summary ---------------------------------------------------
    section("Executive Summary")
    if total:
        dist = ", ".join(f"{counts.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER if counts.get(sev, 0))
        text = (
            f"The analysis identified <b>{total}</b> finding(s): {_esc(dist)}. "
            f"Red Team posture is <b>{posture['red']['score']}/100</b> (grade {posture['red']['grade']}); "
            f"Blue Team posture is <b>{posture['blue']['score']}/100</b> (grade {posture['blue']['grade']})."
        )
    else:
        text = (
            f"No findings were generated for this topology. Posture scores: Red {posture['red']['score']}/100, "
            f"Blue {posture['blue']['score']}/100."
        )
    text += (
        f" The model contains {s['devices']} device(s), {s['links']} link(s), {s['zones']} zone(s) and {s['services']} "
        f"enabled service(s). The analysis checked {red_m.get('flows_checked', 0)} simulated flow(s): "
        f"{red_m.get('total_attack_paths', 0)} succeeded and {blue_m.get('flows_blocked', 0)} were blocked."
    )
    body(text)

    def card(title: str, value_html: str, sub: str) -> str:
        return (
            f'<td width="32%" bgcolor="{panel}"><span style="color:{grey}; font-size:9px; font-weight:bold;">{_esc(title.upper())}</span><br>'
            f'{value_html}<br><span style="color:{grey}; font-size:11px;">{_esc(sub)}</span></td>'
        )

    def big(value: Any) -> str:
        return f'<span style="color:{ink}; font-size:22px; font-weight:bold;">{value}</span><span style="color:{grey}; font-size:12px;"> / 100</span>'

    add('<table width="100%" cellspacing="0" cellpadding="9" border="0"><tr>')
    add(card("Red Team posture", big(posture["red"]["score"]), f"Grade {posture['red']['grade']} · exposure and reachability"))
    add('<td width="2%"></td>')
    add(card("Blue Team posture", big(posture["blue"]["score"]), f"Grade {posture['blue']['grade']} · controls and monitoring"))
    add('<td width="2%"></td>')
    sev_summary = ", ".join(f"{counts.get(sev, 0)} {sev}" for sev in SEVERITY_ORDER if counts.get(sev, 0)) or "none"
    add(card("Findings in this report", f'<span style="color:{ink}; font-size:22px; font-weight:bold;">{total}</span>', sev_summary))
    add('</tr></table>')

    # -- severity distribution -----------------------------------------------
    section("Severity Distribution")
    if total:
        rows = []
        for sev in SEVERITY_ORDER:
            n = counts.get(sev, 0)
            rows.append([_preview_chip(sev), str(n), f"{int(round(100 * n / total))}%"])
        table(["Severity", "Findings", "Share"], rows, right=(1, 2))
    else:
        small("No findings to distribute.")

    # -- topology inventory -----------------------------------------------------
    topo = report["topology"]
    zone_names = {str(z["id"]): str(z["name"]) for z in topo["zones"]}
    section("Topology Inventory")
    small(
        f"{len(topo['zones'])} zone(s) · {len(topo['devices'])} device(s) · {len(topo['links'])} link(s) · "
        f"{len(topo.get('vlans', []))} VLAN record(s) · {len(topo.get('subnets', []))} subnet(s)"
    )
    add(f'<p>{label("Zones")}</p>')
    table(
        ["Zone", "Trust", "Description"],
        [[_esc(z["name"]), str(z["trust"]), _esc(z["description"] or "—")] for z in topo["zones"]],
        right=(1,),
    )
    add(f'<p>{label("Devices")}</p>')
    dev_cells = []
    for d in topo["devices"]:
        svcs = ", ".join(f"{s_['label']}/{s_['port']}" for s_ in d["services"]) or "—"
        nat_parts: list[str] = []
        if d.get("stateful") is not None:
            nat_parts.append("stateful" if d["stateful"] else "stateless")
        nat_parts.extend(d.get("nat_rules", []))
        dev_cells.append(
            [
                _esc(d["name"]),
                _esc(d["kind_label"]),
                _esc(d["zone"]),
                _esc("; ".join(d["interfaces"]) or "—"),
                _esc(svcs),
                _esc("; ".join(nat_parts) or "—"),
            ]
        )
    table(["Device", "Kind", "Zone", "Interfaces", "Services", "NAT / state"], dev_cells)
    add(f'<p>{label("Links")}</p>')
    table(
        ["Endpoint A", "Endpoint B", "Label"],
        [[_esc(ln["a"]), _esc(ln["b"]), _esc(ln["label"] or "—")] for ln in topo["links"]],
    )
    if topo.get("vlans"):
        add(f'<p>{label("VLAN records")}</p>')
        table(
            ["VLAN", "Name", "Subnet", "Zone"],
            [
                [str(v.get("vid", "")), _esc(v.get("name", "")), _esc(v.get("cidr", "") or "—"),
                 _esc(zone_names.get(str(v.get("zone", "")), str(v.get("zone", "")) or "—"))]
                for v in topo["vlans"]
            ],
            right=(0,),
        )
    if topo.get("subnets"):
        add(f'<p>{label("Subnets")}</p>')
        table(
            ["Subnet", "VLAN", "Name", "Zone"],
            [
                [_esc(str(sn.get("cidr", ""))), "" if sn.get("vlan") is None else str(sn.get("vlan")), _esc(str(sn.get("name", ""))),
                 _esc(str(sn.get("zone", "")))]
                for sn in topo["subnets"]
            ],
            right=(1,),
        )

    # -- findings -------------------------------------------------------------
    section(f"Findings ({total})")
    if not report["findings"]:
        small(f"No findings were generated in the {str(rmeta.get('scope_label', 'selected')).lower()} scope.")
    for f in report["findings"]:
        chip = _preview_chip(f["severity"])
        add('<table width="100%" cellspacing="0" cellpadding="3" border="0"><tr>'
            f'<td>{chip} &nbsp;<span style="color:{ink}; font-size:11px; font-weight:bold;">RISK {int(f["risk_score"])}/100</span>'
            f' &nbsp;<span style="color:{grey}; font-size:11px;">{_esc(f["category"])} · {_esc(f["perspective"])}</span></td>'
            f'<td align="right"><span style="color:{grey}; font-size:10px; font-family:monospace;">{_esc(f["id"])}</span></td>'
            '</tr></table>')
        add(f'<p><span style="color:{ink}; font-size:14px; font-weight:bold;">{_esc(f["title"])}</span></p>')
        body(_esc(f["description"]))
        add(f'<p>{label("Why it matters")}<br><span style="color:{soft}; font-size:11px;">{_esc(f["why_it_matters"])}</span></p>')
        affected = f.get("affected_device_names") or f.get("metrics", {}).get("_device_names") or f.get("affected_devices", [])
        segments = ", ".join(str(a) for a in f.get("affected_segments", []))
        affected_text = ", ".join(str(a) for a in affected) + (f" · {segments}" if segments else "")
        if affected_text:
            add(f'<p>{label("Affected")}<br><span style="color:{soft}; font-size:11px;">{_esc(affected_text)}</span></p>')
        if f.get("evidence"):
            items = "".join(f'<li><span style="color:{soft}; font-size:11px;">{_esc(e)}</span></li>' for e in f["evidence"])
            add(f'<p>{label("Evidence from the model and simulation")}</p><ul>{items}</ul>')
        if f.get("score_breakdown"):
            items = "".join(f'<li><span style="color:{grey}; font-size:11px;">{_esc(b)}</span></li>' for b in f["score_breakdown"])
            add(f'<p>{label("Risk scoring")}</p><ul>{items}</ul>')
        add(f'<table width="100%" cellspacing="0" cellpadding="9" bgcolor="#EFEADF" border="0"><tr><td>'
            f'{label("Recommended remediation")}<br><span style="color:{ink}; font-size:11px;">{_esc(f["remediation"])}</span>'
            '</td></tr></table><p></p>')

    # -- remediation plan -----------------------------------------------------
    section("Remediation Plan")
    small("Ordered by severity and risk score. Each item references a finding in this report.")
    if report["remediation_plan"]:
        for item in report["remediation_plan"]:
            add(f'<p><span style="color:{ink}; font-size:11px; font-weight:bold;">{int(item["priority"])}. {_esc(item["title"])}</span><br>'
                f'<span style="color:{grey}; font-size:10px;">{_esc(item["severity"].upper())} · risk {int(item["risk_score"])} · {_esc(item["category"])}</span><br>'
                f'<span style="color:{soft}; font-size:11px;">{_esc(item["remediation"])}</span></p>')
    else:
        small("No remediation is required for the current findings.")

    # -- simulations -----------------------------------------------------------
    section("Simulation Results")
    small("All scenarios are non-destructive and run against the abstract network model. Events are synthetic; no traffic is sent.")
    if report["simulations"]:
        rows = [
            [_esc(sim["name"]), str(sim["attempts"]), str(sim["reachable"]), str(sim["blocked"]), str(sim["alerts"])]
            for sim in report["simulations"]
        ]
        table(["Scenario", "Attempts", "Reached", "Blocked", "Alerts"], rows, right=(1, 2, 3, 4))
    else:
        small("No simulation scenarios were run.")

    # -- control validation ------------------------------------------------------
    section("Control Validation")
    small("How each firewall or router ACL treated the simulated flows (allowed, blocked, logged).")
    if report["control_validation"]:
        rows = [
            [
                _esc(c["device_name"]),
                _esc(c["control"]),
                _esc(c["kind"]),
                str(c["allowed"]),
                str(c["blocked"]),
                "on" if c["logging"] else "off",
            ]
            for c in report["control_validation"]
        ]
        table(["Device", "Control", "Kind", "Allowed", "Blocked", "Logging"], rows, right=(3, 4))
    else:
        small("No firewall or router control handled a simulated flow.")

    # -- requirements ---------------------------------------------------------------
    section("Legitimate Connectivity Requirements")
    small("Intended business flows and whether the modelled configuration still permits them.")
    if report["requirements"]:
        ok_color, bad_color = "#4F7A48", "#A33B31"
        rows = []
        for r in report["requirements"]:
            status = (
                f'<span style="color:{ok_color}; font-size:9px; font-weight:bold;">SATISFIED</span>'
                if r["satisfied"]
                else f'<span style="color:{bad_color}; font-size:9px; font-weight:bold;">NOT SATISFIED</span>'
            )
            rows.append([
                _esc(r["name"]),
                _esc(f"{r['source_name']} → {r['destination_name']}"),
                _esc(str(r["service_label"])),
                status,
            ])
        table(["Requirement", "Path", "Service", "Status"], rows)
    else:
        small("No connectivity requirements are defined.")

    # -- limitations -------------------------------------------------------------------
    section("Limitations")
    limits = "".join(f'<li><span style="color:{soft}; font-size:11px;">{_esc(line)}</span></li>' for line in report["limitations"])
    add(f"<ul>{limits}</ul>")
    small(f"{_esc(APP_NAME)} {_esc(str(rmeta.get('version', '')))} evaluates an abstract model and never sends traffic to real networks. "
          "Findings and scores are derived only from the modelled topology, policies and simulation output.")
    add("</td></tr></table>")
    return "\n".join(out)


def write_report(report: dict[str, Any], path: str | Path) -> Path:
    """Write a report to ``path``; the format follows the file extension."""
    target = Path(path).expanduser()
    suffix = target.suffix.lower()
    if suffix == ".json":
        text = report_to_json(report)
    elif suffix in (".html", ".htm"):
        text = report_to_html(report)
    else:
        raise ValueError("Report file name must end with .html or .json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target
