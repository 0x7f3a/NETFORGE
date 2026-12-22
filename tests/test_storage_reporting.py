"""Tests for SQLite project storage, JSON exchange and report export."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from netforge.core.analysis import analyze_project
from netforge.core.reporting import build_report, report_to_html, report_to_json, write_report
from netforge.core.samples import get_sample
from netforge.core.storage import ProjectStore, StorageError


class StorageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.store = ProjectStore(self.tmp / "netforge-test.db")

    def test_save_load_update_list_delete(self):
        p = get_sample("branch-flat")
        self.assertFalse(self.store.project_exists(p.id))
        self.store.save_project(p)
        self.assertTrue(self.store.project_exists(p.id))
        self.assertEqual(self.store.latest_project_id(), p.id)

        loaded = self.store.load_project(p.id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.id, p.id)
        self.assertEqual(loaded.name, p.name)
        self.assertEqual(len(loaded.devices), len(p.devices))
        self.assertEqual(len(loaded.links), len(p.links))
        self.assertEqual(loaded.validate(), [])

        summaries = self.store.list_projects()
        self.assertEqual(len(summaries), 1)
        s = summaries[0]
        self.assertEqual((s.id, s.name, s.devices, s.links), (p.id, p.name, len(p.devices), len(p.links)))
        self.assertTrue(s.updated_at)

        # Saving again updates the existing record instead of duplicating it.
        loaded.name = "Branch Office (renamed)"
        self.store.save_project(loaded)
        self.assertEqual(len(self.store.list_projects()), 1)
        self.assertEqual(self.store.load_project(p.id).name, "Branch Office (renamed)")

        self.assertTrue(self.store.delete_project(p.id))
        self.assertFalse(self.store.project_exists(p.id))
        self.assertIsNone(self.store.load_project(p.id))
        self.assertEqual(self.store.list_projects(), [])
        self.assertFalse(self.store.delete_project(p.id))

    def test_missing_project_returns_none(self):
        self.assertIsNone(self.store.load_project("prj-does-not-exist"))
        self.assertIsNone(self.store.latest_project_id())

    def test_json_export_and_import(self):
        p = get_sample("enterprise-dmz")
        target = self.store.export_json(p, self.tmp / "nested" / "enterprise.json")
        self.assertTrue(target.is_file())
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], p.name)
        self.assertEqual(len(data["devices"]), len(p.devices))

        imported = self.store.import_json(target)
        self.assertEqual(imported.validate(), [])
        self.assertEqual(imported.name, p.name)
        self.assertEqual([d.name for d in imported.devices], [d.name for d in p.devices])
        self.assertEqual([ln.id for ln in imported.links], [ln.id for ln in p.links])

        bad = self.tmp / "bad.json"
        bad.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(StorageError):
            self.store.import_json(bad)
        with self.assertRaises(StorageError):
            self.store.import_json(self.tmp / "missing.json")
        wrong = self.tmp / "wrong.json"
        wrong.write_text('{"hello": "world"}', encoding="utf-8")
        with self.assertRaises(StorageError):
            self.store.import_json(wrong)

    def test_saved_baselines_crud_and_cascade(self):
        p = get_sample("enterprise-dmz")
        self.store.save_project(p)
        snapshot = p.to_dict()
        first = self.store.save_baseline(p.id, "Before hardening", snapshot)
        second = self.store.save_baseline(p.id, "Current DMZ", snapshot)
        self.assertEqual([b.name for b in self.store.list_baselines(p.id)].__len__(), 2)
        self.assertEqual({b.name for b in self.store.list_baselines(p.id)}, {"Before hardening", "Current DMZ"})
        loaded = self.store.load_baseline(first.id)
        self.assertIsNotNone(loaded)
        summary, data = loaded
        self.assertEqual((summary.id, summary.project_id, summary.name), (first.id, p.id, "Before hardening"))
        self.assertEqual(data["name"], p.name)
        self.assertEqual(len(data["devices"]), len(p.devices))
        self.assertIsNone(self.store.load_baseline("base-missing"))
        with self.assertRaises(StorageError):
            self.store.save_baseline(p.id, "   ", snapshot)
        with self.assertRaises(StorageError):
            self.store.save_baseline("", "No project", snapshot)
        with self.assertRaises(StorageError):
            self.store.save_baseline(p.id, "Bad data", ["not", "an", "object"])  # type: ignore[arg-type]
        # Baselines belong to their project.
        other = get_sample("branch-flat")
        self.store.save_project(other)
        self.assertEqual(self.store.list_baselines(other.id), [])
        self.store.save_baseline(other.id, "Branch", other.to_dict())
        self.assertTrue(self.store.delete_baseline(second.id))
        self.assertFalse(self.store.delete_baseline(second.id))
        self.assertEqual([b.name for b in self.store.list_baselines(p.id)], ["Before hardening"])
        # Deleting the project removes its remaining baselines.
        self.assertTrue(self.store.delete_project(p.id))
        self.assertEqual(self.store.list_baselines(p.id), [])
        self.assertEqual(len(self.store.list_baselines(other.id)), 1)

    def test_typed_settings(self):
        self.assertTrue(self.store.get_bool("confirm_delete", True))
        self.assertEqual(self.store.get_int("event_step_ms", 900), 900)
        self.store.set_bool("confirm_delete", False)
        self.store.set_int("event_step_ms", 450)
        self.assertEqual(self.store.get_bool("confirm_delete", True), False)
        self.assertEqual(self.store.get_int("event_step_ms", 900), 450)
        self.store.set_setting("broken", "not-a-number")
        self.assertEqual(self.store.get_int("broken", 7), 7)


class ReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = get_sample("enterprise-dmz")
        cls.bundle = analyze_project(cls.project, revision=2)
        cls.reports = {scope: build_report(cls.project, cls.bundle, scope) for scope in ("combined", "red", "blue")}
        cls.tmp_ctx = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.tmp_ctx.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp_ctx.cleanup()

    def test_report_metadata_and_scopes(self):
        for scope in ("combined", "red", "blue"):
            r = self.reports[scope]
            self.assertEqual(r["report"]["scope"], scope)
            self.assertEqual(r["report"]["tool"], "NETFORGE")
            self.assertTrue(r["report"]["scope_label"])
            self.assertTrue(r["report"]["generated_at"])
            self.assertEqual(r["project"]["name"], self.project.name)
        red_scope = {f.id for f in self.bundle.findings_for("red")}
        blue_scope = {f.id for f in self.bundle.findings_for("blue")}
        self.assertEqual({f["id"] for f in self.reports["red"]["findings"]}, red_scope)
        self.assertEqual({f["id"] for f in self.reports["blue"]["findings"]}, blue_scope)
        self.assertEqual(len(self.reports["combined"]["findings"]), len(self.bundle.findings))
        self.assertEqual(len(self.reports["combined"]["findings"]), len({f["id"] for f in self.reports["combined"]["findings"]}))
        # An unknown scope falls back to the combined view.
        fallback = build_report(self.project, self.bundle, "nonsense")
        self.assertEqual(fallback["report"]["scope"], "combined")

    def test_report_sections_are_populated_from_the_model(self):
        r = self.reports["combined"]
        topo = r["topology"]
        self.assertEqual(len(topo["devices"]), len(self.project.devices))
        self.assertEqual(len(topo["links"]), len(self.project.links))
        self.assertEqual(len(topo["zones"]), len(self.project.zones))
        self.assertGreater(len(topo["subnets"]), 0)
        self.assertEqual(len(r["simulations"]), len(self.bundle.scenario_summaries))
        self.assertEqual({s["scenario_id"] for s in r["simulations"]}, {s["scenario_id"] for s in self.bundle.scenario_summaries})
        self.assertEqual(len(r["control_validation"]), len(self.bundle.control_validation))
        self.assertEqual(len(r["requirements"]), len(self.project.requirements))
        self.assertEqual(len(r["remediation_plan"]), len(r["findings"]))
        summary = r["summary"]
        self.assertEqual(summary["findings_total"], len(r["findings"]))
        self.assertEqual(summary["devices"], len(self.project.devices))
        self.assertEqual(summary["links"], len(self.project.links))
        self.assertEqual(sum(summary["severity_counts"].values()), len(r["findings"]))
        self.assertIn("red", summary["posture"])
        self.assertIn("blue", summary["posture"])
        self.assertTrue(r["limitations"])

    def test_json_export_is_valid_and_complete(self):
        r = self.reports["combined"]
        text = report_to_json(r)
        parsed = json.loads(text)
        self.assertEqual(parsed["report"]["scope"], "combined")
        self.assertEqual(len(parsed["findings"]), len(r["findings"]))
        self.assertEqual(len(parsed["topology"]["devices"]), len(r["topology"]["devices"]))
        self.assertIn("remediation_plan", parsed)
        self.assertEqual(parsed["report"]["schema"], r["report"]["schema"])

    def test_html_report_is_self_contained_and_readable(self):
        r = self.reports["combined"]
        html = report_to_html(r)
        lower = html.lower()
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("<html", lower)
        self.assertIn("</html>", lower)
        self.assertNotIn("<script", lower, "reports must not embed scripts")
        self.assertNotIn("<link", lower, "reports must not load external stylesheets")
        self.assertNotIn("<img", lower.replace("<image", ""), "reports must not load external images")
        self.assertIn("NETFORGE", html)
        self.assertIn(self.project.name, html)
        # Finding titles, remediation text and limitations are part of the HTML report.
        first = r["findings"][0]
        self.assertIn(first["title"], html)
        self.assertIn(r["remediation_plan"][0]["title"], html)
        self.assertIn(r["limitations"][0][:40], html)
        # HTML escaping is applied to model-supplied text.
        probe = get_sample("enterprise-dmz")
        probe.name = "R&D <script>alert(1)</script>"
        bundle = analyze_project(probe)
        html2 = report_to_html(build_report(probe, bundle, "combined"))
        self.assertNotIn("<script>alert(1)</script>", html2)
        self.assertIn("&lt;script&gt;", html2)

    def test_preview_html_is_qt_friendly_and_safe(self):
        from netforge.core.reporting import report_to_preview_html

        r = self.reports["combined"]
        preview = report_to_preview_html(r)
        self.assertIn(self.project.name, preview)
        self.assertIn(r["findings"][0]["title"], preview)
        self.assertIn(r["remediation_plan"][0]["title"], preview)
        self.assertIn("Limitations", preview)
        self.assertNotIn("<script", preview.lower())
        self.assertNotIn("display:flex", preview)
        self.assertNotIn("display:grid", preview)
        probe = get_sample("enterprise-dmz")
        probe.name = "R&D <script>x</script>"
        bundle = analyze_project(probe)
        preview2 = report_to_preview_html(build_report(probe, bundle, "combined"))
        self.assertNotIn("<script>x</script>", preview2)
        self.assertIn("&lt;script&gt;", preview2)
        # The Qt preview (also used for PDF export) carries the topology inventory.
        self.assertIn("Topology Inventory", preview)
        self.assertIn("LINKS", preview)
        self.assertIn("DEVICES", preview)
        for d in self.project.devices:
            self.assertIn(d.name, preview)
        self.assertIn(r["topology"]["links"][0]["a"], preview)
        # Volatile formatting details: UTC must stay intact and empty VLAN cells stay empty.
        self.assertIn(" UTC", preview)
        self.assertNotIn("U C", preview)
        self.assertNotIn(">None<", preview)
        # Findings carry resolved device names and the preview shows names, not raw ids.
        first = r["findings"][0]
        self.assertEqual(
            first["affected_device_names"],
            [self.project.device(did).name for did in first["affected_devices"]],
        )
        for did, name in zip(first["affected_devices"], first["affected_device_names"]):
            self.assertNotEqual(did, name)
            self.assertIn(name, preview)
        if first["affected_device_names"]:
            self.assertNotIn(first["affected_device_names"][0], first["affected_devices"])

    def test_report_lists_nat_rules_and_firewall_state(self):
        from netforge.core.models import NatRule

        probe = get_sample("enterprise-dmz")
        fw = probe.device_by_name("Edge-FW")
        fw.nat_rules.append(NatRule(name="Publish web", kind="dnat", match="198.51.100.2", translate_to="10.10.10.10", interface="eth0"))
        fw.stateful = False
        bundle = analyze_project(probe)
        report = build_report(probe, bundle, "combined")
        dev = next(d for d in report["topology"]["devices"] if d["name"] == "Edge-FW")
        self.assertFalse(dev["stateful"])
        self.assertTrue(any("DNAT Publish web" in n for n in dev["nat_rules"]))
        html = report_to_html(report)
        self.assertIn("DNAT Publish web", html)
        self.assertIn("stateless", html)
        self.assertIn("NAT / state", html)
        from netforge.core.reporting import report_to_preview_html

        preview = report_to_preview_html(report)
        self.assertIn("DNAT Publish web", preview)
        self.assertIn("stateless", preview)

    def test_write_report_creates_html_and_json_files(self):
        r = self.reports["combined"]
        html_path = write_report(r, self.tmp / "out" / "report.html")
        json_path = write_report(r, self.tmp / "out" / "report.json")
        self.assertTrue(html_path.is_file())
        self.assertTrue(json_path.is_file())
        self.assertIn("<!DOCTYPE html>", html_path.read_text(encoding="utf-8"))
        loaded = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(loaded["report"]["scope"], "combined")
        self.assertEqual(len(loaded["findings"]), len(r["findings"]))
        with self.assertRaises(ValueError):
            write_report(r, self.tmp / "report.txt")


if __name__ == "__main__":
    unittest.main()
