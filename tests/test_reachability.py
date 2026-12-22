"""Tests for the reachability engine (routing, VLAN bridging, firewall policy)."""
from __future__ import annotations

import unittest

from netforge.core.models import FirewallRule, NatRule
from netforge.core.reachability import ReachabilityEngine, any_service, describe_path
from netforge.core.samples import get_sample


def _service(device, name: str):
    return next(s for s in device.services if s.name == name and s.enabled)


class ReachabilityTests(unittest.TestCase):
    def test_hardened_admin_flow_resolves_through_explicit_rule(self):
        p = get_sample("hardened-campus")
        admin = p.device_by_name("Admin-WS")
        app = p.device_by_name("App-Srv")
        result = ReachabilityEngine(p).find_path(admin.id, app.id, _service(app, "ssh"))
        self.assertTrue(result.reachable)
        rule_names = [st.rule_name for st in result.steps if st.rule_name]
        self.assertIn("ALLOW-ADMIN-SSH", rule_names)
        self.assertEqual(result.node_ids[0], admin.id)
        self.assertEqual(result.node_ids[-1], app.id)
        self.assertIn("deliver", [st.mechanism for st in result.steps])
        text = describe_path(result)
        self.assertIn("Admin-WS", text)
        self.assertIn("App-Srv", text)
        self.assertIn("ALLOW-ADMIN-SSH", text)

    def test_hardened_user_ssh_is_denied_by_default_at_core_firewall(self):
        p = get_sample("hardened-campus")
        ws = p.device_by_name("WS-01")
        db = p.device_by_name("DB-Srv")
        result = ReachabilityEngine(p).find_path(ws.id, db.id, _service(db, "ssh"))
        self.assertFalse(result.reachable)
        self.assertEqual(p.device(result.blocked_at).name, "Core-FW")
        self.assertIn("Core-FW", result.blocked_reason)
        self.assertIn("default", result.blocked_reason.lower())
        self.assertIn("Core-FW", describe_path(result))

    def test_hardened_user_flow_allowed_only_for_configured_service(self):
        p = get_sample("hardened-campus")
        eng = ReachabilityEngine(p)
        ws = p.device_by_name("WS-01")
        app = p.device_by_name("App-Srv")
        ok = eng.find_path(ws.id, app.id, _service(app, "https"))
        self.assertTrue(ok.reachable)
        self.assertIn("ALLOW-USERS-APP", [st.rule_name for st in ok.steps if st.rule_name])

        # Same destination, service not allowed from the user zone.
        bad = eng.find_path(ws.id, app.id, _service(app, "ssh"))
        self.assertFalse(bad.reachable)
        self.assertEqual(p.device(bad.blocked_at).name, "Core-FW")

    def test_hardened_public_flows_are_inspected_monitored_and_logged(self):
        p = get_sample("hardened-campus")
        eng = ReachabilityEngine(p)
        internet = p.device_by_name("Internet")
        web = p.device_by_name("Web-Srv")
        result = eng.find_path(internet.id, web.id, _service(web, "https"))
        self.assertTrue(result.reachable)
        self.assertTrue(result.inspected, "Edge-FW should inspect this flow")
        self.assertTrue(result.monitored, "IDS-DMZ should monitor this flow")
        self.assertTrue(result.logged)
        self.assertIn("Edge-FW", [st.device_name for st in result.steps])
        self.assertIn("ALLOW-PUBLIC-HTTPS", [st.rule_name for st in result.steps if st.rule_name])

    def test_l2_bridging_between_workstations_on_same_vlan(self):
        p = get_sample("hardened-campus")
        eng = ReachabilityEngine(p)
        ws1 = p.device_by_name("WS-01")
        ws2 = p.device_by_name("WS-02")
        result = eng.find_path(ws1.id, ws2.id, any_service())
        self.assertTrue(result.reachable)
        names = [st.device_name for st in result.steps]
        self.assertIn("Users-SW", names)
        self.assertNotIn("Core-FW", names, "same-subnet traffic must not leave the access layer")

    def test_enterprise_server_egress_uses_broad_rule_and_disable_blocks_it(self):
        p = get_sample("enterprise-dmz")
        eng = ReachabilityEngine(p)
        db = p.device_by_name("DB-Srv")
        internet = p.device_by_name("Internet")
        https = _service(internet, "https")
        result = eng.find_path(db.id, internet.id, https)
        self.assertTrue(result.reachable)
        self.assertIn("ALLOW-INTERNAL-EGRESS", [st.rule_name for st in result.steps if st.rule_name])

        rule = next(r for d in p.devices for r in d.rules if r.name == "ALLOW-INTERNAL-EGRESS")
        rule.enabled = False
        blocked = ReachabilityEngine(p).find_path(db.id, internet.id, https)
        self.assertFalse(blocked.reachable)
        self.assertEqual(p.device(blocked.blocked_at).name, "Edge-FW")
        self.assertIn("default", blocked.blocked_reason.lower())

    def test_enterprise_guest_reaches_web_but_not_internal_management_ports(self):
        p = get_sample("enterprise-dmz")
        eng = ReachabilityEngine(p)
        guest = p.device_by_name("Guest-WS")
        web = p.device_by_name("Web-Srv")
        allowed = eng.find_path(guest.id, web.id, _service(web, "https"))
        self.assertTrue(allowed.reachable)
        self.assertIn("ALLOW-WEB", [st.rule_name for st in allowed.steps if st.rule_name])

        # Guest traffic must not reach internal SSH on an application server.
        app = p.device_by_name("App-Srv")
        ssh = next((s for s in app.services if s.name == "ssh"), None)
        if ssh is not None:
            denied = eng.find_path(guest.id, app.id, ssh)
            self.assertFalse(denied.reachable)

    def test_unknown_devices_are_not_reachable(self):
        p = get_sample("enterprise-dmz")
        eng = ReachabilityEngine(p)
        internet = p.device_by_name("Internet")
        result = eng.find_path("missing-device", internet.id, _service(internet, "https"))
        self.assertFalse(result.reachable)

    def test_dnat_publishes_internal_service_through_firewall(self):
        p = get_sample("enterprise-dmz")
        fw = p.device_by_name("Edge-FW")
        internet = p.device_by_name("Internet")
        web = p.device_by_name("Web-Srv")
        # Publish the DMZ web server on the firewall WAN address.
        fw.nat_rules.append(NatRule(name="Publish web", kind="dnat", match="198.51.100.2", translate_to="10.10.10.10", interface="eth0"))
        result = ReachabilityEngine(p).find_path(internet.id, web.id, _service(web, "https"))
        self.assertTrue(result.reachable)
        self.assertEqual(result.dst_ip, "10.10.10.10")
        fw_step = next(st for st in result.steps if st.device_name == "Edge-FW" and st.mechanism == "firewall")
        self.assertEqual((fw_step.dnat_from, fw_step.dnat_to), ("198.51.100.2", "10.10.10.10"))
        self.assertIn("DNAT 198.51.100.2→10.10.10.10", describe_path(result))

        # A DNAT rule bound to another interface does not match WAN traffic.
        fw.nat_rules[0].interface = "eth1"
        self.assertIn("10.10.10.10", ReachabilityEngine(p).find_path(internet.id, web.id, _service(web, "https")).dst_ip)
        # A disabled rule has no effect either.
        fw.nat_rules[0].interface = "eth0"
        fw.nat_rules[0].enabled = False
        no_nat = ReachabilityEngine(p).find_path(internet.id, web.id, _service(web, "https"))
        self.assertTrue(all(st.dnat_from == "" for st in no_nat.steps))
        self.assertIn("DNAT", describe_path(result))
        self.assertNotIn("DNAT", describe_path(no_nat))

    def test_snat_translates_source_on_egress(self):
        p = get_sample("enterprise-dmz")
        fw = p.device_by_name("Edge-FW")
        db = p.device_by_name("DB-Srv")
        internet = p.device_by_name("Internet")
        # Empty translate_to uses the egress interface address (eth0 = 198.51.100.2).
        fw.nat_rules.append(NatRule(name="Hide internal", kind="snat", match="10.10.0.0/16", translate_to="", interface="eth0"))
        result = ReachabilityEngine(p).find_path(db.id, internet.id, _service(internet, "https"))
        self.assertTrue(result.reachable)
        self.assertEqual(result.src_ip, "10.10.20.10")
        fw_step = next(st for st in result.steps if st.device_name == "Edge-FW" and st.mechanism == "firewall")
        self.assertEqual((fw_step.snat_from, fw_step.snat_to), ("10.10.20.10", "198.51.100.2"))
        self.assertIn("SNAT 10.10.20.10→198.51.100.2", describe_path(result))

        # A source outside the match network is not translated.
        fw.nat_rules[0].match = "10.99.0.0/16"
        other = ReachabilityEngine(p).find_path(db.id, internet.id, _service(internet, "https"))
        self.assertTrue(other.reachable)
        self.assertTrue(all(st.snat_from == "" for st in other.steps))

    def test_stateless_firewall_requires_reverse_rule_for_reply(self):
        p = get_sample("enterprise-dmz")
        fw = p.device_by_name("Edge-FW")
        db = p.device_by_name("DB-Srv")
        internet = p.device_by_name("Internet")
        # The flow is allowed forward by ALLOW-INTERNAL-EGRESS.
        ok = ReachabilityEngine(p).find_path(db.id, internet.id, _service(internet, "https"))
        self.assertTrue(ok.reachable)
        # Without stateful tracking the reply is denied by the default deny policy.
        fw.stateful = False
        blocked = ReachabilityEngine(p).find_path(db.id, internet.id, _service(internet, "https"))
        self.assertFalse(blocked.reachable)
        self.assertTrue(blocked.return_blocked)
        self.assertEqual(p.device(blocked.blocked_at).name, "Edge-FW")
        self.assertIn("return traffic", blocked.blocked_reason)
        self.assertIn("deny", [st.mechanism for st in blocked.steps])
        # An explicit reverse rule makes the flow usable again.
        fw.rules.insert(0, FirewallRule(name="ALLOW-REPLY", action="allow", src_zones=["z-untrusted"], dst_zones=["z-internal"], services=["https"], logging=True))
        restored = ReachabilityEngine(p).find_path(db.id, internet.id, _service(internet, "https"))
        self.assertTrue(restored.reachable)
        self.assertFalse(restored.return_blocked)

    def test_engine_exposes_ids_sensors_and_monitors(self):
        p = get_sample("hardened-campus")
        eng = ReachabilityEngine(p)
        self.assertEqual(len(eng.ids_sensors()), 4)
        self.assertGreaterEqual(len(eng.monitors), 1)
        expected = {d.name for d in p.devices if d.kind == "ids"}
        self.assertEqual({d.name for d in eng.ids_sensors()}, expected)


if __name__ == "__main__":
    unittest.main()
