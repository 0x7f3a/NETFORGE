"""Tests for the non-destructive simulation engine and synthetic events."""
from __future__ import annotations

import unittest

from netforge.core.samples import get_sample
from netforge.core.simulation import (
    ANALYSIS_SCENARIO_IDS,
    SCENARIO_BY_ID,
    SCENARIOS,
    SimulationResult,
    flow_key,
    format_offset,
    run_all_scenarios,
    run_scenario,
)

EVENT_TYPES = {"attempt", "control", "alert", "success", "blocked"}


class SimulationTests(unittest.TestCase):
    def test_scenario_catalogue(self):
        ids = [s.id for s in SCENARIOS]
        self.assertEqual(
            ids,
            ["perimeter-breach", "lateral-movement", "ransomware", "data-exfiltration", "mgmt-exposure", "insider-sweep"],
        )
        self.assertEqual(ANALYSIS_SCENARIO_IDS, ids[:5])
        for s in SCENARIOS:
            self.assertTrue(s.name and s.tactic and s.description and s.objective)
            self.assertIs(SCENARIO_BY_ID[s.id], s)

    def test_simulation_is_deterministic(self):
        a = run_scenario(get_sample("enterprise-dmz"), "perimeter-breach")
        b = run_scenario(get_sample("enterprise-dmz"), "perimeter-breach")
        self.assertEqual([p.key for p in a.paths], [p.key for p in b.paths])
        self.assertEqual([p.risk for p in a.paths], [p.risk for p in b.paths])
        self.assertEqual([e.to_dict() for e in a.events], [e.to_dict() for e in b.events])
        self.assertEqual(a.metrics(), b.metrics())

        runs = run_all_scenarios(get_sample("hardened-campus"))
        self.assertEqual(list(runs.keys()), ANALYSIS_SCENARIO_IDS)
        for sid, result in runs.items():
            self.assertIsInstance(result, SimulationResult)
            self.assertEqual(result.scenario_id, sid)
        # Every catalogue scenario can be run on demand, including the sixth one.
        insider = run_scenario(get_sample("hardened-campus"), "insider-sweep")
        self.assertEqual(insider.scenario_id, "insider-sweep")
        self.assertEqual(insider.metrics()["attempts"], len(insider.paths))

    def test_synthetic_events_are_ordered_and_typed(self):
        result = run_scenario(get_sample("enterprise-dmz"), "perimeter-breach")
        self.assertGreater(len(result.events), 0)
        offsets = [e.offset for e in result.events]
        self.assertEqual(offsets, sorted(offsets), "events must be ordered by time")
        self.assertEqual([e.seq for e in result.events], list(range(1, len(result.events) + 1)))
        path_keys = {p.key for p in result.paths}
        for event in result.events:
            self.assertIn(event.type, EVENT_TYPES)
            self.assertIn(event.severity, {"info", "low", "medium", "high", "critical"})
            self.assertTrue(event.device_name)
            self.assertTrue(event.message)
            self.assertGreaterEqual(event.offset, 0)
            if event.flow_key:
                self.assertIn(event.flow_key, path_keys)
        for p in result.paths:
            key_parts = p.key.split("|")
            self.assertEqual(len(key_parts), 4)
            self.assertEqual(key_parts[0], "perimeter-breach")
        self.assertTrue(any(e.type == "attempt" for e in result.events))

    def test_format_offset_and_flow_key(self):
        self.assertEqual(format_offset(0), "T+00:00")
        self.assertEqual(format_offset(75), "T+01:15")
        self.assertEqual(format_offset(3661), "T+1:01:01")
        self.assertEqual(flow_key("scenario", "a", "b", "https"), "scenario|a|b|https")

    def test_metrics_are_consistent_with_paths(self):
        for sid in ANALYSIS_SCENARIO_IDS:
            result = run_scenario(get_sample("branch-flat"), sid)
            m = result.metrics()
            self.assertEqual(m["attempts"], len(result.paths))
            self.assertEqual(m["attempts"], m["reachable"] + m["blocked"])
            self.assertEqual(m["reachable"], len(result.allowed_paths))
            self.assertEqual(m["blocked"], len(result.blocked_paths))
            self.assertEqual(m["alerts"], len(result.alert_events))
            self.assertEqual(m["entries"], len(result.entries))
            if m["attempts"]:
                self.assertAlmostEqual(m["success_rate"] + m["block_rate"], 1.0, places=2)

    def test_hardened_perimeter_is_blocked_at_the_right_layer(self):
        p = get_sample("hardened-campus")
        result = run_scenario(p, "perimeter-breach")
        self.assertEqual(len(result.paths), 2)
        self.assertTrue(all(pth.reachable for pth in result.paths))
        self.assertEqual({pth.service for pth in result.paths}, {"dns", "https"})
        for path in result.paths:
            self.assertTrue(path.inspected and path.monitored and path.logged)
            self.assertGreater(path.risk, 0)
            self.assertTrue(path.dst_ip)
            self.assertTrue(path.steps)
            self.assertIn(path.target_device, {d.id for d in p.devices})
        self.assertEqual(result.metrics()["reachable"], 2)
        self.assertEqual(result.metrics()["blocked"], 0)

    def test_branch_flat_exposes_services_without_inspection(self):
        result = run_scenario(get_sample("branch-flat"), "perimeter-breach")
        self.assertGreaterEqual(len(result.paths), 2)
        reachable = result.allowed_paths
        self.assertTrue(any(p.service == "http" for p in reachable))
        self.assertTrue(any(p.service == "ssh" for p in reachable))
        for path in reachable:
            self.assertFalse(path.inspected, "branch sample has no inspecting firewall")
            self.assertFalse(path.monitored, "branch sample has no IDS")

    def test_footholds_are_untrusted_workstations_only(self):
        hardened = get_sample("hardened-campus")
        lateral = run_scenario(hardened, "lateral-movement")
        entry_names = [hardened.device(e).name for e in lateral.entries]
        self.assertEqual(entry_names, ["WS-01", "WS-02", "WS-03"])
        self.assertNotIn("Admin-WS", entry_names, "high-trust management workstations are not footholds")

        enterprise = get_sample("enterprise-dmz")
        lateral_e = run_scenario(enterprise, "lateral-movement")
        entry_e = [enterprise.device(e).name for e in lateral_e.entries]
        self.assertIn("Guest-WS", entry_e, "workstations in low-trust zones count as footholds")
        self.assertIn("WS-01", entry_e)
        self.assertTrue(all(enterprise.zone_trust(enterprise.device(e).zone) < 70 for e in lateral_e.entries))

    def test_ransomware_on_hardened_campus_is_fully_blocked(self):
        hardened = get_sample("hardened-campus")
        result = run_scenario(hardened, "ransomware")
        self.assertEqual(len(result.paths), 3)
        self.assertEqual(result.metrics()["reachable"], 0)
        self.assertEqual(result.metrics()["blocked"], 3)
        for path in result.paths:
            self.assertFalse(path.reachable)
            self.assertTrue(path.blocked_at_name)
            self.assertTrue(path.blocked_reason)

    def test_entry_override_runs_from_a_specific_device(self):
        p = get_sample("enterprise-dmz")
        ws = p.device_by_name("WS-01")
        result = run_scenario(p, "perimeter-breach", entry_override=ws.id)
        self.assertEqual(result.entries, [ws.id])
        self.assertEqual(result.params.get("entry_override", ws.id), ws.id)
        self.assertGreater(len(result.paths), 0)
        self.assertTrue(all(path.entry_device == ws.id for path in result.paths))

        empty = run_scenario(p, "perimeter-breach", entry_override="no-such-device")
        self.assertEqual(empty.entries, [])
        self.assertEqual(empty.paths, [])
        self.assertIn("No untrusted entry device", empty.note)
        with self.assertRaises(ValueError):
            run_scenario(p, "unknown-scenario")

    def test_data_exfiltration_finds_egress_flows(self):
        p = get_sample("enterprise-dmz")
        result = run_scenario(p, "data-exfiltration")
        allowed = result.allowed_paths
        self.assertTrue(allowed)
        self.assertTrue(any(path.target_name == "Internet" for path in allowed))
        self.assertTrue(any("ALLOW-INTERNAL-EGRESS" in [st.get("rule_name") for st in path.steps] for path in allowed))
        self.assertGreater(result.metrics()["alerts"], 0)
        # Targets are servers only; workstations must not be exfiltration sources.
        for path in allowed:
            self.assertEqual(p.device(path.entry_device).kind, "server")

    def test_result_roundtrip(self):
        result = run_scenario(get_sample("enterprise-dmz"), "perimeter-breach")
        data = result.to_dict()
        clone = SimulationResult.from_dict(data)
        self.assertEqual(clone.metrics(), result.metrics())
        self.assertEqual([p.key for p in clone.paths], [p.key for p in result.paths])
        self.assertEqual([e.to_dict() for e in clone.events], [e.to_dict() for e in result.events])
        self.assertEqual(clone.note, result.note)
        # Paths expose a human-readable trace of the modelled hops.
        for path in result.paths:
            self.assertIn("→", path.path_text())


if __name__ == "__main__":
    unittest.main()
