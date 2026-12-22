"""Tests for the topology model, validation and serialisation."""
from __future__ import annotations

import unittest

from netforge.core.models import (
    DEVICE_KINDS,
    Link,
    NatRule,
    Project,
    Requirement,
    format_vlan_list,
    new_device,
    new_project,
    parse_network,
    parse_vlan_list,
    valid_ipv4,
)
from netforge.core.samples import SAMPLES, get_sample


class ModelTests(unittest.TestCase):
    def test_default_zones_and_trust_levels(self):
        p = new_project("Zones", "trust boundaries")
        self.assertEqual([z.id for z in p.zones], ["z-untrusted", "z-dmz", "z-internal", "z-management"])
        trusts = {z.name: z.trust for z in p.zones}
        self.assertEqual(trusts["Untrusted"], 0)
        self.assertLess(trusts["Untrusted"], trusts["DMZ"])
        self.assertLess(trusts["DMZ"], trusts["Internal"])
        self.assertLess(trusts["Internal"], trusts["Management"])
        self.assertEqual(p.validate(), [])

    def test_new_device_creates_sensible_defaults(self):
        p = new_project("Fresh", "")
        for index, kind in enumerate(DEVICE_KINDS):
            p.devices.append(new_device(p, kind, float(index * 20), 40.0))
        self.assertEqual(len(p.devices), len(DEVICE_KINDS))
        names = [d.name for d in p.devices]
        self.assertEqual(len(set(names)), len(names), "default names must be unique")
        for dev in p.devices:
            self.assertIn(dev.kind, DEVICE_KINDS)
            self.assertIn(dev.zone, {z.id for z in p.zones})
            self.assertTrue(dev.interfaces, f"{dev.kind} should get default interfaces")

        fw = next(d for d in p.devices if d.kind == "firewall")
        self.assertEqual(fw.default_action, "deny")
        self.assertEqual([i.name for i in fw.interfaces], ["eth0", "eth1"])

        switch = next(d for d in p.devices if d.kind == "switch")
        self.assertTrue(all(i.mode == "access" for i in switch.interfaces))

        # A device kind that is not in the catalogue falls back to a safe default.
        fallback = new_device(p, "not-a-kind", 0.0, 0.0)
        self.assertIn(fallback.kind, DEVICE_KINDS)

        problems = p.validate()
        self.assertFalse([m for m in problems if "used more than once" in m or "unknown kind" in m])

    def test_ip_network_and_vlan_helpers(self):
        self.assertTrue(valid_ipv4("10.0.0.1"))
        self.assertTrue(valid_ipv4("192.168.1.254"))
        self.assertFalse(valid_ipv4("256.1.1.1"))
        self.assertFalse(valid_ipv4("10.0.0"))
        self.assertFalse(valid_ipv4(""))
        self.assertIsNotNone(parse_network("10.0.0.0/24"))
        self.assertIsNotNone(parse_network("10.0.0.5/24"))
        self.assertIsNone(parse_network("10.0.0.0/33"))
        self.assertIsNone(parse_network("not-a-network"))

        self.assertEqual(parse_vlan_list("10, 20-22, 30, 10"), [10, 20, 21, 22, 30])
        self.assertEqual(parse_vlan_list("10; 20,30"), [10, 20, 30])
        for bad in ("bad, 5000, 0", "10, 5000", "30-20"):
            with self.assertRaises(ValueError, msg=bad):
                parse_vlan_list(bad)
        self.assertEqual(parse_vlan_list("10,"), [10], "trailing separators are tolerated")
        vlans = [10, 20, 21, 22, 30]
        self.assertEqual(parse_vlan_list(format_vlan_list(vlans)), vlans)

    def test_sample_projects_are_valid(self):
        self.assertEqual(len(SAMPLES), 3)
        for meta in SAMPLES:
            p = get_sample(meta["id"])
            self.assertEqual(p.validate(), [], f"sample {meta['id']} should validate cleanly")
            self.assertGreaterEqual(len(p.devices), 8)
            self.assertGreaterEqual(len(p.links), 6)
            self.assertGreaterEqual(len(p.zones), 4)
            self.assertTrue(p.requirements, "samples must define legitimate connectivity requirements")
        with self.assertRaises(ValueError):
            get_sample("does-not-exist")

    def test_serialisation_roundtrip_preserves_model(self):
        p = get_sample("enterprise-dmz")
        data = p.to_dict()
        clone = Project.from_dict(data)
        self.assertEqual(clone.validate(), [])
        self.assertEqual(clone.to_dict(), data)
        self.assertEqual(len(clone.devices), len(p.devices))
        self.assertEqual(len(clone.links), len(p.links))
        self.assertEqual(len(clone.zones), len(p.zones))
        self.assertEqual([r.name for r in clone.requirements], [r.name for r in p.requirements])
        rule_names = [r.name for d in clone.devices for r in d.rules]
        self.assertIn("ALLOW-INTERNAL-EGRESS", rule_names)
        # Round-tripped data can be analysed the same way as the original.
        from netforge.core.analysis import analyze_project

        self.assertEqual(analyze_project(clone).findings, analyze_project(get_sample("enterprise-dmz")).findings)

    def test_validation_catches_configuration_problems(self):
        # Duplicate device names.
        p = get_sample("hardened-campus")
        p.devices[1].name = p.devices[0].name
        self.assertTrue(any("used more than once" in m for m in p.validate()))

        # Invalid interface IP address.
        p = get_sample("hardened-campus")
        p.devices[0].interfaces[0].ip = "999.1.1.1"
        self.assertTrue(any("not a valid IPv4 address" in m for m in p.validate()))

        # Link to a device that does not exist.
        p = get_sample("hardened-campus")
        p.links.append(Link(a_device="ghost", a_iface="eth0", b_device=p.devices[0].id, b_iface="eth0"))
        self.assertTrue(any("references a device that does not exist" in m for m in p.validate()))

        # Trust outside 0..100.
        p = get_sample("hardened-campus")
        p.zones[0].trust = 250
        self.assertTrue(any("trust must be between 0 and 100" in m for m in p.validate()))

        # Rule with an unknown action and a rule with an unknown service.
        p = get_sample("hardened-campus")
        rule = next(r for d in p.devices for r in d.rules)
        rule.action = "permit"
        rule.services = ["not-a-service"]
        issues = p.validate()
        self.assertTrue(any("action must be allow or deny" in m for m in issues))
        self.assertTrue(any("unknown service" in m for m in issues))

        # Requirements with a missing device and with identical endpoints.
        p = get_sample("hardened-campus")
        p.requirements.append(Requirement(name="Broken", source="missing", destination=p.devices[0].id, service="https"))
        p.requirements.append(Requirement(name="Loop", source=p.devices[0].id, destination=p.devices[0].id, service="https"))
        issues = p.validate()
        self.assertTrue(any("source device that does not exist" in m for m in issues))
        self.assertTrue(any("same source and destination" in m for m in issues))

    def test_enabled_services_and_subnets(self):
        p = get_sample("hardened-campus")
        web = p.device_by_name("Web-Srv")
        self.assertIsNotNone(web)
        enabled = web.enabled_services()
        self.assertTrue(enabled)
        self.assertTrue(all(s.enabled for s in enabled))
        self.assertIn("https", [s.name for s in enabled])
        subnets = p.derived_subnets()
        self.assertIsInstance(subnets, list)
        self.assertGreater(len(subnets), 0)

    def test_nat_rules_and_stateful_round_trip(self):
        p = get_sample("enterprise-dmz")
        fw = p.device_by_name("Edge-FW")
        fw.nat_rules.append(NatRule(name="Publish web", kind="dnat", match="198.51.100.2", translate_to="10.10.10.10", interface="eth0"))
        fw.nat_rules.append(NatRule(name="Hide internal", kind="snat", match="10.10.0.0/16", translate_to="", interface="eth0"))
        fw.stateful = False
        clone = Project.from_dict(p.to_dict())
        cfw = clone.device_by_name("Edge-FW")
        self.assertFalse(cfw.stateful)
        self.assertEqual([r.kind for r in cfw.nat_rules], ["dnat", "snat"])
        self.assertEqual(cfw.nat_rules[0].translate_to, "10.10.10.10")
        self.assertEqual(cfw.nat_rules[1].match, "10.10.0.0/16")
        self.assertEqual(clone.validate(), [])
        # Older project files without the new fields load with defaults.
        data = p.to_dict()
        for d in data["devices"]:
            d.pop("nat_rules", None)
            d.pop("stateful", None)
        legacy = Project.from_dict(data)
        self.assertEqual(legacy.device_by_name("Edge-FW").nat_rules, [])
        self.assertTrue(legacy.device_by_name("Edge-FW").stateful)

    def test_invalid_nat_rules_are_reported_by_validation(self):
        p = get_sample("enterprise-dmz")
        fw = p.device_by_name("Edge-FW")
        fw.nat_rules = [
            NatRule(name="Bad subnet", kind="dnat", match="198.51.100.0/24", translate_to="10.10.10.10"),
            NatRule(name="Bad target", kind="dnat", match="198.51.100.2", translate_to="not-an-ip"),
            NatRule(name="Bad iface", kind="snat", match="10.10.0.0/16", translate_to="", interface="eth99"),
            NatRule(name="Bad match", kind="snat", match="nonsense", translate_to="198.51.100.2"),
        ]
        issues = p.validate()
        self.assertTrue(any("Bad subnet" in m and "single IPv4 address" in m for m in issues))
        self.assertTrue(any("Bad target" in m and "valid IPv4 address" in m for m in issues))
        self.assertTrue(any("Bad iface" in m and "unknown interface" in m for m in issues))
        self.assertTrue(any("Bad match" in m and "not a valid IPv4 network" in m for m in issues))
        # A valid DNAT /32 and an interface-less SNAT validate cleanly.
        fw.nat_rules = [
            NatRule(name="Publish web", kind="dnat", match="198.51.100.2", translate_to="10.10.10.10", interface="eth0"),
            NatRule(name="Hide internal", kind="snat", match="10.10.0.0/16", translate_to=""),
        ]
        self.assertEqual(p.validate(), [])


if __name__ == "__main__":
    unittest.main()
