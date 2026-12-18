"""Findings, severity levels and transparent risk scoring.

Risk score model
----------------
Every finding has a *base* score that comes from the nature of the issue.
Modifiers then add or remove points based on evidence (exposure, inspection,
monitoring, asset criticality).  The final score is clamped to 0..100 and
mapped to a severity level:

    >= 80  critical
    >= 60  high
    >= 40  medium
    >= 20  low
    <  20  info

The breakdown is stored with every finding, so each rating can be explained.

Posture score
-------------
The posture score starts at 100 (higher is better).  Each finding deducts
``weight[severity] * (0.6 + 0.4 * risk_score / 100)`` points, where the
weights are critical 16, high 9, medium 5, low 2.5 and info 0.5.  If any
critical finding exists the score is capped at 84 so that a critical
exposure cannot produce grade A.  Grades: A >= 85, B >= 70, C >= 55,
D >= 40, F < 40.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#D0574C",
    "high": "#D4824F",
    "medium": "#C8A24A",
    "low": "#7C93A6",
    "info": "#8A8A8F",
}

#: Posture deduction weight per severity level.
SEVERITY_DEDUCTION: dict[str, float] = {
    "critical": 16.0,
    "high": 9.0,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.5,
}


def severity_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def compute_risk(base: int, modifiers: list[tuple[str, int]] | None = None) -> tuple[int, str, list[str]]:
    """Return ``(score, severity, breakdown_lines)`` for a base score and modifiers."""
    modifiers = modifiers or []
    raw = base + sum(int(v) for _, v in modifiers)
    score = max(0, min(100, int(raw)))
    sev = severity_for_score(score)
    breakdown = [f"Base score: {int(base)}"]
    breakdown += [f"{label}: {int(value):+d}" for label, value in modifiers]
    if raw != score:
        breakdown.append(f"Clamped to {score} (allowed range 0..100)")
    breakdown.append(f"Final risk score: {score} / 100 ({sev})")
    return score, sev, breakdown


def finding_id(code: str, fingerprint: str) -> str:
    digest = hashlib.sha1(fingerprint.encode("utf-8")).hexdigest()[:6].upper()
    return f"{code}-{digest}"


def grade_for_posture(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


@dataclass
class Finding:
    """A single evidence-backed security finding."""

    id: str
    code: str
    title: str
    description: str
    severity: str
    risk_score: int
    score_breakdown: list[str] = field(default_factory=list)
    affected_devices: list[str] = field(default_factory=list)  # device ids
    affected_segments: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    why_it_matters: str = ""
    remediation: str = ""
    category: str = "Configuration"
    perspective: str = "both"  # red | blue | both — where the finding is surfaced
    fingerprint: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "code": self.code,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "score_breakdown": list(self.score_breakdown),
            "affected_devices": list(self.affected_devices),
            "affected_segments": list(self.affected_segments),
            "evidence": list(self.evidence),
            "why_it_matters": self.why_it_matters,
            "remediation": self.remediation,
            "category": self.category,
            "perspective": self.perspective,
            "fingerprint": self.fingerprint,
            "metrics": dict(self.metrics),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(
            id=str(data.get("id") or ""),
            code=str(data.get("code") or ""),
            title=str(data.get("title") or ""),
            description=str(data.get("description") or ""),
            severity=str(data.get("severity") or "info"),
            risk_score=int(data.get("risk_score", 0)),
            score_breakdown=[str(x) for x in data.get("score_breakdown", [])],
            affected_devices=[str(x) for x in data.get("affected_devices", [])],
            affected_segments=[str(x) for x in data.get("affected_segments", [])],
            evidence=[str(x) for x in data.get("evidence", [])],
            why_it_matters=str(data.get("why_it_matters") or ""),
            remediation=str(data.get("remediation") or ""),
            category=str(data.get("category") or "Configuration"),
            perspective=str(data.get("perspective") or "both"),
            fingerprint=str(data.get("fingerprint") or ""),
            metrics=dict(data.get("metrics") or {}),
        )


def make_finding(
    code: str,
    key: str,
    *,
    title: str,
    description: str,
    category: str,
    perspective: str,
    base: int,
    modifiers: list[tuple[str, int]] | None = None,
    affected_devices: list[str] | None = None,
    affected_segments: list[str] | None = None,
    evidence: list[str] | None = None,
    why_it_matters: str = "",
    remediation: str = "",
    metrics: dict[str, Any] | None = None,
) -> Finding:
    """Build a finding with computed risk, stable id and stable fingerprint."""
    score, severity, breakdown = compute_risk(base, modifiers)
    fingerprint = f"{code}|{key}"
    return Finding(
        id=finding_id(code, fingerprint),
        code=code,
        title=title,
        description=description,
        severity=severity,
        risk_score=score,
        score_breakdown=breakdown,
        affected_devices=sorted(set(affected_devices or [])),
        affected_segments=list(dict.fromkeys(affected_segments or [])),
        evidence=list(dict.fromkeys(evidence or [])),
        why_it_matters=why_it_matters,
        remediation=remediation,
        category=category,
        perspective=perspective,
        fingerprint=fingerprint,
        metrics=dict(metrics or {}),
    )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def posture_from_findings(findings: list[Finding]) -> tuple[int, str, list[str]]:
    """Compute the posture score (0..100, higher is better) from findings."""
    breakdown: list[str] = []
    total = 0.0
    for f in findings:
        weight = SEVERITY_DEDUCTION.get(f.severity, 0.5)
        deduction = weight * (0.6 + 0.4 * f.risk_score / 100.0)
        total += deduction
        breakdown.append(f"{f.title} — {f.severity} risk {f.risk_score} → −{deduction:.1f}")
    raw = 100.0 - total
    score = int(round(max(0.0, min(100.0, raw))))
    if any(f.severity == "critical" for f in findings):
        if score > 84:
            breakdown.append("Critical finding present: score capped at 84.")
        score = min(score, 84)
    breakdown.insert(
        0,
        "Start at 100. Each finding deducts weight × (0.6 + 0.4 × risk/100); weights: critical 16, high 9, medium 5, low 2.5, info 0.5.",
    )
    breakdown.append(f"Posture score: {score} / 100 (grade {grade_for_posture(score)})")
    return score, grade_for_posture(score), breakdown
