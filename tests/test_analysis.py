"""Tests for security analysis, findings, posture scoring and what-if comparison."""
from __future__ import annotations

import re
import unittest

from netforge.core.analysis import LIMITATIONS, analyze_project, compare_bundles
from netforge.core.findings import SEVERITY_ORDER
from netforge.core.samples import get_sample
from netforge.core.simulation import ANALYSIS_SCENARIO_IDS

ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9-]*-[0-9A-F]{6}$")


def _disable_rule(project, device_name: str, rule_name: str) -> None:
    device = project.device_by_name(device_name)
    rule = next(r for r in device.rules if r.name == rule_name)
    rule.enabled = False


class AnalysisTests(unittest.TestCase):
    def test_sample_postures_and_finding_counts(self):
        expected = {
            "branch-flat": ((0, "F"), (57, "C"), 18),
            "enterprise-dmz": ((55, "C"), (89, "A"), 13),
            "hardened-campus": ((91, "A"), (98, "A"), 4),
        }
        for sid, (red, blue, total) in expected.items():
            p = get_sample(sid)
            bundle = analyze_project(p, revision=7)
            self.assertEqual(bundle.posture_for("red"), red, f"{sid} red posture")
            self.assertEqual(bundle.posture_for("blue"), blue, f"{sid} blue posture")
            self.assertEqual(len(bundle.findings), total, f"{sid} findings")
            self.assertEqual(bundle.revision, 7)
            self.assertEqual(bundle.project_name, p.name)
            self.assertEqual([s["scenario_id"] for s in bundle.scenario_summaries], ANALYSIS_SCENARIO_IDS)
            self.assertEqual(list(bundle.scenario_events.keys()), ANALYSIS_SCENARIO_IDS)
            self.assertTrue(all(r["satisfied"] for r in bundle.requirements), f"{sid} requirements")
            self.assertEqual(bundle.limitations, LIMITATIONS)
            self.assertTrue(LIMITATIONS)

    def test_analysis_is_deterministic(self):
        p = get_sample("enterprise-dmz")
        a = analyze_project(p)
        b = analyze_project(get_sample("enterprise-dmz"))
        self.assertEqual([(f.id, f.severity, f.risk_score) for f in a.findings], [(f.id, f.severity, f.risk_score) for f in b.findings])
        self.assertEqual(a.posture_for("red"), b.posture_for("red"))
        self.assertEqual(a.posture_for("blue"), b.posture_for("blue"))
        self.assertEqual(a.red_metrics, b.red_metrics)
        self.assertEqual(a.blue_metrics, b.blue_metrics)

    def test_findings_are_evidence_backed(self):
        for sid in ("branch-flat", "enterprise-dmz", "hardened-campus"):
            p = get_sample(sid)
            bundle = analyze_project(p)
            device_ids = {d.id for d in p.devices}
            seen_ids = set()
            for f in bundle.findings:
                self.assertRegex(f.id, ID_PATTERN, f"{sid}: {f.id}")
                self.assertNotIn(f.id, seen_ids, "finding ids must be unique")
                seen_ids.add(f.id)
                self.assertTrue(f.title.strip())
                self.assertTrue(f.description.strip())
                self.assertTrue(f.category.strip())
                self.assertIn(f.severity, SEVERITY_ORDER)
                self.assertTrue(0 <= f.risk_score <= 100)
                self.assertTrue(f.score_breakdown, f"{f.id} should explain its risk score")
                self.assertTrue(f.evidence, f"{f.id} should cite evidence from the model")
                self.assertTrue(f.why_it_matters.strip())
                self.assertTrue(f.remediation.strip())
                self.assertTrue(f.fingerprint)
                self.assertIn(f.perspective, {"red", "blue", "both"})
                for did in f.affected_devices:
                    self.assertIn(did, device_ids, f"{f.id} references an unknown device")
                # The score breakdown ends with the final risk score.
                self.assertIn(str(f.risk_score), f.score_breakdown[-1])

    def test_red_and_blue_use_the_same_model_with_different_views(self):
        p = get_sample("enterprise-dmz")
        bundle = analyze_project(p)
        red = bundle.findings_for("red")
        blue = bundle.findings_for("blue")
        red_ids = {f.id for f in red}
        blue_ids = {f.id for f in blue}
        both_ids = {f.id for f in bundle.findings if f.perspective == "both"}
        red_only = {f.id for f in bundle.findings if f.perspective == "red"}
        blue_only = {f.id for f in bundle.findings if f.perspective == "blue"}
        self.assertTrue(both_ids <= red_ids and both_ids <= blue_ids)
        self.assertTrue(red_only <= red_ids and not (red_only & blue_ids))
        self.assertTrue(blue_only <= blue_ids and not (blue_only & red_ids))
        self.assertEqual(red_ids | blue_ids, {f.id for f in bundle.findings})
        self.assertNotEqual(len(red), len(blue), "the two perspectives should surface different findings")
        self.assertEqual(bundle.severity_counts_for("red"), bundle.severity_counts_for("red"))
        self.assertEqual(sum(bundle.severity_counts_for("blue").values()), len(blue))

    def test_branch_flat_surfaces_expected_weaknesses(self):
        p = get_sample("branch-flat")
        bundle = analyze_project(p)
        codes = {f.code for f in bundle.findings}
        for code in (
            "EXPOSED-SERVICE",
            "OVERPERMISSIVE-RULE",
            "DEFAULT-ALLOW",
            "NO-IDS",
            "CLEARTEXT-SERVICE",
            "WEAK-AUTH",
            "INSUFFICIENT-LOGGING",
            "DATA-EXFILTRATION",
            "LATERAL-MOVEMENT",
            "RANSOMWARE-PATH",
            "MGMT-EXPOSURE",
            "UNPROTECTED-TRANSIT",
        ):
            self.assertIn(code, codes)
        top = bundle.findings_for("red")[0]
        self.assertEqual(top.severity, "critical")
        self.assertGreaterEqual(top.risk_score, 80)
        self.assertEqual(bundle.posture_for("red")[1], "F")
        self.assertLessEqual(bundle.posture_for("red")[0], 20)

    def test_hardened_campus_has_no_critical_or_high_findings(self):
        bundle = analyze_project(get_sample("hardened-campus"))
        for f in bundle.findings:
            self.assertNotIn(f.severity, ("critical", "high"), f.title)
        self.assertEqual(bundle.posture_for("red")[1], "A")
        self.assertEqual(bundle.posture_for("blue")[1], "A")
        self.assertGreater(bundle.posture_for("blue")[0], 95)

    def test_metrics_and_control_validation(self):
        p = get_sample("enterprise-dmz")
        bundle = analyze_project(p)
        red = bundle.metrics_for("red")
        blue = bundle.metrics_for("blue")
        self.assertEqual(red["flows_checked"], len(bundle.flows))
        self.assertEqual(red["total_attack_paths"], len(bundle.reachable_flows()))
        self.assertTrue(0.0 <= red["detection_rate"] <= 1.0)
        self.assertEqual(blue["firewalls"], 1)
        self.assertEqual(blue["firewalls_default_deny"], 1)
        self.assertEqual(blue["requirements_total"], len(p.requirements))
        self.assertEqual(blue["requirements_satisfied"], sum(1 for r in bundle.requirements if r["satisfied"]))
        self.assertEqual(blue["flows_checked"], len(bundle.flows))
        self.assertEqual(blue["flows_blocked"], sum(1 for f in bundle.flows if not f.reachable))

        controls = bundle.control_validation
        self.assertTrue(controls)
        names = {c["control"] for c in controls}
        self.assertIn("ALLOW-INTERNAL-EGRESS", names)
        for rec in controls:
            self.assertTrue(rec["device_name"])
            self.assertIn(rec["kind"], {"rule", "default"})
            self.assertGreaterEqual(rec["allowed"] + rec["blocked"], 1)

        hardened = analyze_project(get_sample("hardened-campus"))
        hm = hardened.metrics_for("blue")
        self.assertEqual(hm["ids_sensors"], 4)
        self.assertEqual(hm["firewalls"], hm["firewalls_default_deny"])
        self.assertGreaterEqual(hm["monitored_domains"], 1)

    def test_what_if_rule_change_resolves_findings_and_closes_paths(self):
        p = get_sample("enterprise-dmz")
        baseline = analyze_project(p, revision=0)

        changed = get_sample("enterprise-dmz")
        _disable_rule(changed, "Edge-FW", "ALLOW-INTERNAL-EGRESS")
        current = analyze_project(changed, revision=1)

        blue = compare_bundles(baseline, current, "blue")
        self.assertTrue(blue.has_changes)
        self.assertEqual(blue.posture_before, 89)
        self.assertEqual(blue.posture_after, 91)
        self.assertEqual(blue.posture_delta, 2)
        self.assertEqual(len(blue.resolved), 1)
        self.assertEqual(len(blue.introduced), 0)
        self.assertEqual(len(blue.no_longer_available), 8, "eight egress flows should no longer be reachable")
        self.assertEqual(len(blue.newly_available), 0)
        self.assertEqual(blue.broken_requirements, [])
        self.assertEqual(blue.severity_after["low"], blue.severity_before["low"] - 1)
        for flow in blue.no_longer_available:
            self.assertIn("scenario_name", flow)
            self.assertIn("entry_name", flow)
            self.assertIn("target_name", flow)
            self.assertIn("service_label", flow)
            self.assertIn("port", flow)
            self.assertTrue(flow["scenario_name"])
        internet_flows = [f for f in blue.no_longer_available if f["target_name"] == "Internet"]
        self.assertGreaterEqual(len(internet_flows), 6, "server-to-Internet egress flows should be closed")
        counts = blue.summary_counts()
        self.assertEqual(counts["resolved"], 1)
        self.assertEqual(counts["no_longer_available"], 8)

        red = compare_bundles(baseline, current, "red")
        self.assertTrue(red.has_changes)
        self.assertGreater(red.posture_after, red.posture_before)
        self.assertEqual(len(red.resolved), 2)
        self.assertEqual(len(red.introduced), 0)
        self.assertEqual(len(red.no_longer_available), 8)

    def test_what_if_reports_broken_legitimate_connectivity(self):
        baseline = analyze_project(get_sample("hardened-campus"), revision=0)
        changed = get_sample("hardened-campus")
        _disable_rule(changed, "Core-FW", "ALLOW-USERS-APP")
        current = analyze_project(changed, revision=1)

        for mode in ("red", "blue"):
            diff = compare_bundles(baseline, current, mode)
            self.assertTrue(diff.has_changes)
            broken = [r["name"] for r in diff.broken_requirements]
            self.assertIn("Users reach the application portal", broken)
            self.assertEqual(diff.restored_requirements, [])
            self.assertEqual(len(diff.unsatisfied_requirements), 1)
            self.assertEqual(len(diff.satisfied_requirements), len(baseline.requirements) - 1)
            self.assertTrue(diff.no_longer_available)
            self.assertEqual(diff.newly_available, [])

        red = compare_bundles(baseline, current, "red")
        self.assertEqual(red.posture_delta, 2)
        self.assertEqual(len(red.resolved), 1)
        blue = compare_bundles(baseline, current, "blue")
        self.assertEqual(blue.posture_delta, 0)
        self.assertEqual(blue.resolved, [])
        self.assertEqual(blue.introduced, [])

    def test_what_if_without_changes_is_clean(self):
        p = get_sample("enterprise-dmz")
        baseline = analyze_project(p)
        current = analyze_project(get_sample("enterprise-dmz"))
        for mode in ("red", "blue"):
            diff = compare_bundles(baseline, current, mode)
            self.assertFalse(diff.has_changes)
            self.assertEqual(diff.posture_delta, 0)
            self.assertEqual(len(diff.resolved), 0)
            self.assertEqual(len(diff.introduced), 0)
            self.assertEqual(len(diff.changed), 0)
            self.assertEqual(len(diff.newly_available), 0)
            self.assertEqual(len(diff.no_longer_available), 0)
            self.assertTrue(all(v == 0 for k, v in diff.summary_counts().items() if k != "unchanged"))
            self.assertGreater(diff.unchanged, 0)

    def test_what_if_detects_introduced_findings_when_a_rule_is_broadened(self):
        baseline = analyze_project(get_sample("hardened-campus"))
        changed = get_sample("hardened-campus")
        fw = changed.device_by_name("Core-FW")
        broad = next(r for r in fw.rules if r.name == "ALLOW-ADMIN-SSH")
        broad.action = "allow"
        broad.services = ["ssh", "rdp", "telnet", "smb"]
        broad.src_zones = []
        broad.logging = False
        current = analyze_project(changed, revision=1)
        diff = compare_bundles(baseline, current, "red")
        self.assertTrue(diff.has_changes)
        self.assertGreater(len(diff.introduced), 0, "broadening management access must introduce findings")
        self.assertLess(diff.posture_delta, 0)
        self.assertTrue(all(f.severity in SEVERITY_ORDER for f in diff.introduced))
        titles = " | ".join(f.title.lower() for f in diff.introduced)
        self.assertTrue(any(word in titles for word in ("management", "ssh", "rdp", "rule", "exposed")))


if __name__ == "__main__":
    unittest.main()
