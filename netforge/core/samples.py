"""Built-in sample projects.

Three topologies show the range of the analysis:

* ``branch-flat``      — a small branch office with a flat LAN and a permissive firewall (weak posture).
* ``enterprise-dmz``   — a segmented enterprise edge with a DMZ, guest network and one flat internal VLAN.
* ``hardened-campus``  — a segmented campus with an internal firewall and IDS coverage on every segment.

All samples are plain data.  The analysis output for each sample comes from
the same engines that analyse user-created projects.
"""
from __future__ import annotations

from typing import Callable

from .models import (
    Device,
    FirewallRule,
    Interface,
    Link,
    Project,
    Requirement,
    SERVICE_CATALOG,
    Service,
    StaticRoute,
    VLAN,
    Zone,
)


# ---------------------------------------------------------------------------
# Builders for readable sample definitions
# ---------------------------------------------------------------------------


def _svc(name: str, exposure: str = "internal", auth: str = "strong",
         encrypted: bool | None = None, bound_to: str = "", description: str = "") -> Service:
    info = SERVICE_CATALOG[name]
    enc = (not info["cleartext"]) if encrypted is None else encrypted
    return Service(
        name=name,
        port=int(info["port"]),
        protocol=str(info["protocol"]),
        exposure=exposure,
        encrypted=enc,
        auth=auth,
        bound_to=bound_to,
        description=description,
    )


def _routed(name: str, ip: str, prefix: int = 24, description: str = "") -> Interface:
    return Interface(name=name, ip=ip, prefix=prefix, mode="routed", description=description)


def _access(name: str, vlan: int, description: str = "") -> Interface:
    return Interface(name=name, mode="access", vlan=vlan, description=description)


def _rule(rule_id: str, name: str, action: str = "allow", **kw) -> FirewallRule:
    return FirewallRule(id=rule_id, name=name, action=action, **kw)


def _link(link_id: str, a: str, a_if: str, b: str, b_if: str, label: str = "") -> Link:
    return Link(id=link_id, a_device=a, a_iface=a_if, b_device=b, b_iface=b_if, label=label)


def _internet_services() -> list[Service]:
    return [
        _svc("https", "public", "strong", True, "eth0", "External HTTPS endpoints"),
        _svc("dns", "public", "strong", False, "eth0", "External name resolvers"),
        _svc("http", "public", "strong", False, "eth0", "External HTTP endpoints"),
    ]


def _req(req_id: str, name: str, source: str, destination: str, service: str, description: str = "") -> Requirement:
    return Requirement(id=req_id, name=name, source=source, destination=destination, service=service, description=description)


# ---------------------------------------------------------------------------
# Sample 1: Branch office, flat network
# ---------------------------------------------------------------------------


def build_branch_flat() -> Project:
    project = Project(
        id="prj-branch-flat",
        name="Branch Office - Flat Network",
        description=(
            "Small branch office. One flat VLAN carries users, servers and the router uplink. The edge firewall "
            "permits any-any traffic, logs nothing and has no IDS coverage. A partner server sits behind the "
            "branch router without a firewall."
        ),
        zones=[
            Zone(id="z-untrusted", name="Untrusted", trust=0, color="#7A4A46", description="External networks."),
            Zone(id="z-partner", name="Partner", trust=40, color="#4B6A6A", description="Partner network."),
            Zone(id="z-internal", name="Internal", trust=60, color="#4E6472", description="Branch users and servers."),
            Zone(id="z-management", name="Management", trust=90, color="#5E6B52", description="Administrative network (unused in this branch)."),
        ],
        vlans=[
            VLAN(id="vlan-1", vid=1, name="Flat LAN", cidr="10.0.0.0/24", zone="z-internal",
                 description="Single VLAN for users, servers, router and firewall uplink."),
        ],
    )

    project.devices = [
        Device(
            id="dev-internet", name="Internet", kind="router", zone="z-untrusted", x=140, y=220,
            criticality="high", default_action="allow", logging=True,
            interfaces=[_routed("eth0", "198.51.100.1", 30, "Untrusted anchor (models external hosts)")],
            services=_internet_services(),
            notes="Anchor for the untrusted network. Its services model external hosts for egress checks.",
        ),
        Device(
            id="dev-edge-fw", name="Edge-FW", kind="firewall", zone="z-internal", x=420, y=220,
            criticality="high", default_action="allow", logging=False, inspection=False,
            interfaces=[_routed("eth0", "198.51.100.2", 30, "WAN"), _routed("eth1", "10.0.0.254", 24, "LAN")],
            rules=[
                _rule(
                    "rule-permit-all", "PERMIT-ALL", "allow",
                    logging=False, description="Temporary any-any permit left in production.",
                ),
            ],
            notes="Legacy firewall. Default allow, no logging, no inspection.",
        ),
        Device(
            id="dev-branch-router", name="Branch-Router", kind="router", zone="z-internal", x=700, y=220,
            criticality="high", default_action="allow", logging=True,
            interfaces=[_routed("eth0", "10.0.0.1", 24, "LAN"), _routed("eth1", "10.0.50.1", 24, "Partner link")],
            routes=[StaticRoute("0.0.0.0/0", "eth0", "Default route to Edge-FW")],
            notes="Routes between the branch LAN and the partner segment. No ACL.",
        ),
        Device(
            id="dev-core-sw", name="Core-SW", kind="switch", zone="z-internal", x=700, y=420,
            default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 1) for n in range(1, 7)],
        ),
        Device(
            id="dev-partner-sw", name="Partner-SW", kind="switch", zone="z-partner", x=1020, y=220,
            default_action="allow",
            interfaces=[_access("ge-0/0/1", 1), _access("ge-0/0/2", 1)],
        ),
        Device(
            id="dev-partner-srv", name="Partner-Srv", kind="server", zone="z-partner", x=1020, y=420,
            criticality="high",
            interfaces=[_routed("eth0", "10.0.50.10", 24)],
            services=[
                _svc("https", "internal", "strong", True, description="Partner portal"),
                _svc("ssh", "internal", "weak", description="Partner server administration"),
            ],
        ),
        Device(
            id="dev-web-srv", name="Web-Srv", kind="server", zone="z-internal", x=480, y=650,
            criticality="high",
            interfaces=[_routed("eth0", "10.0.0.10", 24)],
            services=[
                _svc("http", "public", "weak", False, description="Company intranet portal (also published to the Internet)"),
                _svc("ssh", "public", "weak", description="Remote administration, accidentally published"),
                _svc("smb", "internal", "strong", description="File share on the web server"),
            ],
        ),
        Device(
            id="dev-db-srv", name="DB-Srv", kind="server", zone="z-internal", x=700, y=650,
            criticality="critical",
            interfaces=[_routed("eth0", "10.0.0.20", 24)],
            services=[
                _svc("sql", "internal", "weak", description="Customer database"),
                _svc("ssh", "internal", "weak", description="Database administration"),
            ],
        ),
        Device(
            id="dev-ws-01", name="WS-01", kind="workstation", zone="z-internal", x=920, y=650,
            criticality="normal",
            interfaces=[_routed("eth0", "10.0.0.31", 24)],
        ),
        Device(
            id="dev-ws-02", name="WS-02", kind="workstation", zone="z-internal", x=1120, y=650,
            criticality="normal",
            interfaces=[_routed("eth0", "10.0.0.32", 24)],
        ),
    ]

    project.links = [
        _link("lnk-01", "dev-internet", "eth0", "dev-edge-fw", "eth0", "WAN"),
        _link("lnk-02", "dev-edge-fw", "eth1", "dev-core-sw", "ge-0/0/6", "LAN uplink"),
        _link("lnk-03", "dev-branch-router", "eth0", "dev-core-sw", "ge-0/0/1", "Router LAN"),
        _link("lnk-04", "dev-branch-router", "eth1", "dev-partner-sw", "ge-0/0/1", "Partner link"),
        _link("lnk-05", "dev-partner-sw", "ge-0/0/2", "dev-partner-srv", "eth0"),
        _link("lnk-06", "dev-core-sw", "ge-0/0/2", "dev-web-srv", "eth0"),
        _link("lnk-07", "dev-core-sw", "ge-0/0/3", "dev-db-srv", "eth0"),
        _link("lnk-08", "dev-core-sw", "ge-0/0/4", "dev-ws-01", "eth0"),
        _link("lnk-09", "dev-core-sw", "ge-0/0/5", "dev-ws-02", "eth0"),
    ]

    project.requirements = [
        _req("req-web", "Users reach the web portal", "dev-ws-01", "dev-web-srv", "http", "Intranet portal on HTTP."),
        _req("req-db", "Users query the database directly", "dev-ws-01", "dev-db-srv", "sql", "Legacy client connects straight to SQL."),
        _req("req-partner", "Users reach the partner portal", "dev-ws-01", "dev-partner-srv", "https", "Partner portal on HTTPS."),
        _req("req-updates", "Web server downloads vendor updates", "dev-web-srv", "dev-internet", "https", "Outbound HTTPS to vendor mirrors."),
    ]
    return project


# ---------------------------------------------------------------------------
# Sample 2: Enterprise DMZ with a flat internal VLAN
# ---------------------------------------------------------------------------


def build_enterprise_dmz() -> Project:
    project = Project(
        id="prj-enterprise-dmz",
        name="Enterprise DMZ - Segmented Edge",
        description=(
            "Enterprise edge with a default-deny firewall, a DMZ for public services, a guest network and a "
            "management network. Guests are isolated. The internal VLAN still mixes users, applications and "
            "databases, so lateral movement inside the Internal zone is possible. One broad egress rule is not logged."
        ),
        zones=[
            Zone(id="z-untrusted", name="Untrusted", trust=0, color="#7A4A46", description="External networks."),
            Zone(id="z-guest", name="Guest", trust=20, color="#5C5566", description="Guest wireless and visitor devices."),
            Zone(id="z-dmz", name="DMZ", trust=30, color="#8A6E38", description="Public-facing services."),
            Zone(id="z-internal", name="Internal", trust=60, color="#4E6472", description="Users, applications and databases."),
            Zone(id="z-management", name="Management", trust=90, color="#5E6B52", description="Administrative network."),
        ],
        vlans=[
            VLAN(id="vlan-10", vid=10, name="DMZ", cidr="10.10.10.0/24", zone="z-dmz"),
            VLAN(id="vlan-20", vid=20, name="Internal", cidr="10.10.20.0/24", zone="z-internal"),
            VLAN(id="vlan-30", vid=30, name="Management", cidr="10.10.30.0/24", zone="z-management"),
            VLAN(id="vlan-40", vid=40, name="Guest", cidr="10.10.40.0/24", zone="z-guest"),
        ],
    )

    project.devices = [
        Device(
            id="dev-internet", name="Internet", kind="router", zone="z-untrusted", x=140, y=300,
            criticality="high", default_action="allow",
            interfaces=[_routed("eth0", "198.51.100.1", 30, "Untrusted anchor")],
            services=_internet_services(),
        ),
        Device(
            id="dev-edge-fw", name="Edge-FW", kind="firewall", zone="z-dmz", x=420, y=300,
            criticality="critical", default_action="deny", logging=True, inspection=True,
            interfaces=[
                _routed("eth0", "198.51.100.2", 30, "WAN"),
                _routed("eth1", "10.10.10.1", 24, "DMZ"),
                _routed("eth2", "10.10.20.1", 24, "Internal"),
                _routed("eth3", "10.10.30.1", 24, "Management"),
                _routed("eth4", "10.10.40.1", 24, "Guest"),
            ],
            rules=[
                _rule("rule-web", "ALLOW-WEB", "allow", dst_cidrs=["10.10.10.10/32"], services=["https", "http"],
                      logging=True, description="Public access to the DMZ web portal."),
                _rule("rule-dns", "ALLOW-DNS", "allow", src_zones=["z-internal", "z-guest"],
                      dst_cidrs=["10.10.10.53/32"], services=["dns"], logging=True,
                      description="Internal users and guests resolve names through the DMZ resolver."),
                _rule("rule-int-web", "ALLOW-INTERNAL-WEB", "allow", src_zones=["z-internal"],
                      dst_cidrs=["10.10.10.10/32"], services=["https"], logging=True,
                      description="Internal users reach the web portal over HTTPS."),
                _rule("rule-admin", "ALLOW-ADMIN-MGMT", "allow", src_zones=["z-management"],
                      services=["ssh", "rdp", "https"], logging=True,
                      description="Administrators manage servers from the management network."),
                _rule("rule-egress", "ALLOW-INTERNAL-EGRESS", "allow", src_zones=["z-internal"],
                      services=["https", "http", "dns"], logging=False,
                      description="Internal users browse the Internet and resolve external names."),
            ],
            notes="Default deny with inspection. Rule ALLOW-INTERNAL-EGRESS is broad and unlogged.",
        ),
        Device(
            id="dev-dmz-sw", name="DMZ-SW", kind="switch", zone="z-dmz", x=720, y=100, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 10) for n in range(1, 6)],
        ),
        Device(
            id="dev-core-sw", name="Core-SW", kind="switch", zone="z-internal", x=1080, y=100, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 20) for n in range(1, 7)],
        ),
        Device(
            id="dev-mgmt-sw", name="Mgmt-SW", kind="switch", zone="z-management", x=1440, y=100, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 30) for n in range(1, 4)],
        ),
        Device(
            id="dev-guest-sw", name="Guest-SW", kind="switch", zone="z-guest", x=1760, y=100, default_action="allow",
            interfaces=[_access("ge-0/0/1", 40), _access("ge-0/0/2", 40)],
        ),
        Device(
            id="dev-web-srv", name="Web-Srv", kind="server", zone="z-dmz", x=720, y=320, criticality="high",
            interfaces=[_routed("eth0", "10.10.10.10", 24)],
            services=[
                _svc("https", "public", "strong", True, description="Customer web portal"),
                _svc("http", "internal", "weak", False, description="Legacy HTTP listener kept for redirects"),
                _svc("ssh", "internal", "weak", description="Server administration"),
            ],
        ),
        Device(
            id="dev-dns-srv", name="DNS-Srv", kind="server", zone="z-dmz", x=720, y=460, criticality="high",
            interfaces=[_routed("eth0", "10.10.10.53", 24)],
            services=[_svc("dns", "public", "strong", description="Authoritative and recursive resolver for the enterprise")],
        ),
        Device(
            id="dev-mail-srv", name="Mail-Srv", kind="server", zone="z-dmz", x=720, y=600, criticality="normal",
            interfaces=[_routed("eth0", "10.10.10.25", 24)],
            services=[_svc("smtp", "public", "strong", description="Inbound mail relay (no permit rule exists)")],
        ),
        Device(
            id="dev-ids-dmz", name="IDS-DMZ", kind="ids", zone="z-dmz", x=900, y=460,
            interfaces=[Interface(name="monitor0", mode="access", vlan=10)],
            notes="Mirrors VLAN 10 on DMZ-SW.",
        ),
        Device(
            id="dev-app-srv", name="App-Srv", kind="server", zone="z-internal", x=1080, y=320, criticality="high",
            interfaces=[_routed("eth0", "10.10.20.20", 24)],
            services=[
                _svc("https", "internal", "strong", True, description="Internal application API"),
                _svc("ssh", "internal", "strong", description="Application server administration"),
            ],
        ),
        Device(
            id="dev-db-srv", name="DB-Srv", kind="server", zone="z-internal", x=1080, y=460, criticality="critical",
            interfaces=[_routed("eth0", "10.10.20.10", 24)],
            services=[
                _svc("sql", "internal", "strong", True, description="Production database"),
                _svc("ssh", "internal", "weak", description="Database administration with shared password"),
            ],
        ),
        Device(
            id="dev-ws-01", name="WS-01", kind="workstation", zone="z-internal", x=1080, y=600,
            interfaces=[_routed("eth0", "10.10.20.31", 24)],
        ),
        Device(
            id="dev-ws-02", name="WS-02", kind="workstation", zone="z-internal", x=1260, y=600,
            interfaces=[_routed("eth0", "10.10.20.32", 24)],
        ),
        Device(
            id="dev-ids-core", name="IDS-Core", kind="ids", zone="z-internal", x=1260, y=440,
            interfaces=[Interface(name="monitor0", mode="access", vlan=20)],
            notes="Mirrors VLAN 20 on Core-SW.",
        ),
        Device(
            id="dev-admin-ws", name="Admin-WS", kind="workstation", zone="z-management", x=1440, y=320,
            criticality="high",
            interfaces=[_routed("eth0", "10.10.30.10", 24)],
        ),
        Device(
            id="dev-mgmt-jump", name="Mgmt-Jump", kind="server", zone="z-management", x=1440, y=460,
            criticality="high",
            interfaces=[_routed("eth0", "10.10.30.20", 24)],
            services=[
                _svc("https", "internal", "strong", True, description="Jump host console"),
                _svc("ssh", "internal", "strong", description="Administrative jump host"),
            ],
        ),
        Device(
            id="dev-guest-ws", name="Guest-WS", kind="workstation", zone="z-guest", x=1760, y=320,
            criticality="low",
            interfaces=[_routed("eth0", "10.10.40.10", 24)],
        ),
    ]

    project.links = [
        _link("lnk-01", "dev-internet", "eth0", "dev-edge-fw", "eth0", "WAN"),
        _link("lnk-02", "dev-edge-fw", "eth1", "dev-dmz-sw", "ge-0/0/1", "DMZ uplink"),
        _link("lnk-03", "dev-edge-fw", "eth2", "dev-core-sw", "ge-0/0/1", "Internal uplink"),
        _link("lnk-04", "dev-edge-fw", "eth3", "dev-mgmt-sw", "ge-0/0/1", "Management uplink"),
        _link("lnk-05", "dev-edge-fw", "eth4", "dev-guest-sw", "ge-0/0/1", "Guest uplink"),
        _link("lnk-06", "dev-dmz-sw", "ge-0/0/2", "dev-web-srv", "eth0"),
        _link("lnk-07", "dev-dmz-sw", "ge-0/0/3", "dev-dns-srv", "eth0"),
        _link("lnk-08", "dev-dmz-sw", "ge-0/0/4", "dev-ids-dmz", "monitor0", "SPAN VLAN 10"),
        _link("lnk-09", "dev-dmz-sw", "ge-0/0/5", "dev-mail-srv", "eth0"),
        _link("lnk-10", "dev-core-sw", "ge-0/0/2", "dev-app-srv", "eth0"),
        _link("lnk-11", "dev-core-sw", "ge-0/0/3", "dev-db-srv", "eth0"),
        _link("lnk-12", "dev-core-sw", "ge-0/0/4", "dev-ws-01", "eth0"),
        _link("lnk-13", "dev-core-sw", "ge-0/0/5", "dev-ws-02", "eth0"),
        _link("lnk-14", "dev-core-sw", "ge-0/0/6", "dev-ids-core", "monitor0", "SPAN VLAN 20"),
        _link("lnk-15", "dev-mgmt-sw", "ge-0/0/2", "dev-admin-ws", "eth0"),
        _link("lnk-16", "dev-mgmt-sw", "ge-0/0/3", "dev-mgmt-jump", "eth0"),
        _link("lnk-17", "dev-guest-sw", "ge-0/0/2", "dev-guest-ws", "eth0"),
    ]

    project.requirements = [
        _req("req-web", "Users reach the web portal", "dev-ws-01", "dev-web-srv", "https"),
        _req("req-dns", "Users resolve names", "dev-ws-01", "dev-dns-srv", "dns"),
        _req("req-admin-app", "Admins reach application servers over SSH", "dev-admin-ws", "dev-app-srv", "ssh"),
        _req("req-public-web", "Public users reach the web portal", "dev-internet", "dev-web-srv", "https"),
        _req("req-guest-dns", "Guests resolve names", "dev-guest-ws", "dev-dns-srv", "dns"),
    ]
    return project


# ---------------------------------------------------------------------------
# Sample 3: Hardened, segmented campus
# ---------------------------------------------------------------------------


def build_hardened_campus() -> Project:
    project = Project(
        id="prj-hardened-campus",
        name="Hardened Campus - Segmented",
        description=(
            "Campus network with two firewalls (Edge-FW and Core-FW), separate VLANs for DMZ, users, servers and "
            "management, default-deny policies, logging and inspection enabled, and an IDS sensor on every segment. "
            "Users can reach only the application portal; administrators manage servers from the management network."
        ),
        zones=[
            Zone(id="z-untrusted", name="Untrusted", trust=0, color="#7A4A46", description="External networks."),
            Zone(id="z-dmz", name="DMZ", trust=30, color="#8A6E38", description="Public-facing services."),
            Zone(id="z-users", name="Users", trust=50, color="#4E6472", description="User workstations."),
            Zone(id="z-servers", name="Servers", trust=70, color="#4A6258", description="Application, database and file servers."),
            Zone(id="z-management", name="Management", trust=90, color="#5E6B52", description="Administrative network."),
        ],
        vlans=[
            VLAN(id="vlan-10", vid=10, name="DMZ", cidr="10.40.10.0/24", zone="z-dmz"),
            VLAN(id="vlan-20", vid=20, name="Users", cidr="10.50.10.0/24", zone="z-users"),
            VLAN(id="vlan-25", vid=25, name="Servers", cidr="10.50.20.0/24", zone="z-servers"),
            VLAN(id="vlan-30", vid=30, name="Management", cidr="10.50.30.0/24", zone="z-management"),
            VLAN(id="vlan-99", vid=99, name="Edge-Core transit", cidr="10.99.0.0/30", zone="",
                 description="Point-to-point link between Edge-FW and Core-FW."),
        ],
    )

    project.devices = [
        Device(
            id="dev-internet", name="Internet", kind="router", zone="z-untrusted", x=110, y=280,
            criticality="high", default_action="allow",
            interfaces=[_routed("eth0", "198.51.100.1", 30, "Untrusted anchor")],
            services=_internet_services(),
        ),
        Device(
            id="dev-edge-fw", name="Edge-FW", kind="firewall", zone="z-dmz", x=380, y=280,
            criticality="critical", default_action="deny", logging=True, inspection=True,
            interfaces=[
                _routed("eth0", "198.51.100.2", 30, "WAN"),
                _routed("eth1", "10.40.10.1", 24, "DMZ"),
                _routed("eth2", "10.99.0.1", 30, "Transit to Core-FW"),
            ],
            routes=[StaticRoute("10.50.0.0/16", "eth2", "Campus networks behind Core-FW")],
            rules=[
                _rule("rule-pub-https", "ALLOW-PUBLIC-HTTPS", "allow", dst_cidrs=["10.40.10.10/32"],
                      services=["https"], logging=True, description="Public access to the web portal."),
                _rule("rule-pub-dns", "ALLOW-PUBLIC-DNS", "allow", dst_cidrs=["10.40.10.53/32"],
                      services=["dns"], logging=True, description="Public and campus DNS resolution."),
                _rule("rule-campus-dns", "ALLOW-CAMPUS-DNS", "allow", src_cidrs=["10.50.0.0/16"],
                      dst_cidrs=["10.40.10.53/32"], services=["dns"], logging=True,
                      description="Campus hosts use the DMZ resolver."),
            ],
        ),
        Device(
            id="dev-core-fw", name="Core-FW", kind="firewall", zone="z-servers", x=760, y=280,
            criticality="critical", default_action="deny", logging=True, inspection=True,
            interfaces=[
                _routed("eth0", "10.50.10.1", 24, "Users"),
                _routed("eth1", "10.50.20.1", 24, "Servers"),
                _routed("eth2", "10.99.0.2", 30, "Transit to Edge-FW"),
                _routed("eth3", "10.50.30.1", 24, "Management"),
            ],
            routes=[StaticRoute("0.0.0.0/0", "eth2", "Default route to Edge-FW")],
            rules=[
                _rule("rule-users-app", "ALLOW-USERS-APP", "allow", src_zones=["z-users"],
                      dst_cidrs=["10.50.20.10/32"], services=["https"], logging=True,
                      description="Users reach the application portal."),
                _rule("rule-users-dns", "ALLOW-USERS-DNS", "allow", src_zones=["z-users"],
                      dst_cidrs=["10.40.10.53/32"], services=["dns"], logging=True,
                      description="Users resolve names through the DMZ resolver."),
                _rule("rule-admin-ssh", "ALLOW-ADMIN-SSH", "allow", src_zones=["z-management"],
                      dst_cidrs=["10.50.20.0/24"], services=["ssh"], logging=True,
                      description="Administrators manage servers over SSH."),
            ],
        ),
        Device(
            id="dev-dmz-sw", name="DMZ-SW", kind="switch", zone="z-dmz", x=660, y=80, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 10) for n in range(1, 5)],
        ),
        Device(
            id="dev-users-sw", name="Users-SW", kind="switch", zone="z-users", x=1060, y=80, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 20) for n in range(1, 6)],
        ),
        Device(
            id="dev-servers-sw", name="Servers-SW", kind="switch", zone="z-servers", x=1420, y=80, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 25) for n in range(1, 6)],
        ),
        Device(
            id="dev-mgmt-sw", name="Mgmt-SW", kind="switch", zone="z-management", x=1800, y=80, default_action="allow",
            interfaces=[_access(f"ge-0/0/{n}", 30) for n in range(1, 5)],
        ),
        Device(
            id="dev-web-srv", name="Web-Srv", kind="server", zone="z-dmz", x=660, y=420, criticality="high",
            interfaces=[_routed("eth0", "10.40.10.10", 24)],
            services=[_svc("https", "public", "strong", True, description="Customer web portal")],
        ),
        Device(
            id="dev-dns-srv", name="DNS-Srv", kind="server", zone="z-dmz", x=660, y=560, criticality="high",
            interfaces=[_routed("eth0", "10.40.10.53", 24)],
            services=[_svc("dns", "public", "strong", description="Resolver for the campus")],
        ),
        Device(
            id="dev-ids-dmz", name="IDS-DMZ", kind="ids", zone="z-dmz", x=480, y=440,
            interfaces=[Interface(name="monitor0", mode="access", vlan=10)],
            notes="Mirrors VLAN 10 on DMZ-SW.",
        ),
        Device(
            id="dev-ws-01", name="WS-01", kind="workstation", zone="z-users", x=1060, y=420,
            interfaces=[_routed("eth0", "10.50.10.31", 24)],
        ),
        Device(
            id="dev-ws-02", name="WS-02", kind="workstation", zone="z-users", x=1060, y=560,
            interfaces=[_routed("eth0", "10.50.10.32", 24)],
        ),
        Device(
            id="dev-ws-03", name="WS-03", kind="workstation", zone="z-users", x=1060, y=700,
            interfaces=[_routed("eth0", "10.50.10.33", 24)],
        ),
        Device(
            id="dev-ids-users", name="IDS-Users", kind="ids", zone="z-users", x=1240, y=560,
            interfaces=[Interface(name="monitor0", mode="access", vlan=20)],
            notes="Mirrors VLAN 20 on Users-SW.",
        ),
        Device(
            id="dev-app-srv", name="App-Srv", kind="server", zone="z-servers", x=1420, y=420, criticality="high",
            interfaces=[_routed("eth0", "10.50.20.10", 24)],
            services=[
                _svc("https", "internal", "strong", True, description="Application portal"),
                _svc("ssh", "internal", "strong", description="Application server administration"),
            ],
        ),
        Device(
            id="dev-db-srv", name="DB-Srv", kind="server", zone="z-servers", x=1420, y=560, criticality="critical",
            interfaces=[_routed("eth0", "10.50.20.20", 24)],
            services=[
                _svc("sql", "internal", "strong", True, description="Production database"),
                _svc("ssh", "internal", "strong", description="Database administration"),
            ],
        ),
        Device(
            id="dev-file-srv", name="File-Srv", kind="server", zone="z-servers", x=1420, y=700, criticality="high",
            interfaces=[_routed("eth0", "10.50.20.30", 24)],
            services=[
                _svc("smb", "internal", "strong", description="Department file shares"),
                _svc("ssh", "internal", "strong", description="File server administration"),
            ],
        ),
        Device(
            id="dev-ids-servers", name="IDS-Servers", kind="ids", zone="z-servers", x=1600, y=420,
            interfaces=[Interface(name="monitor0", mode="access", vlan=25)],
            notes="Mirrors VLAN 25 on Servers-SW.",
        ),
        Device(
            id="dev-admin-ws", name="Admin-WS", kind="workstation", zone="z-management", x=1800, y=420,
            criticality="high",
            interfaces=[_routed("eth0", "10.50.30.10", 24)],
        ),
        Device(
            id="dev-mgmt-jump", name="Mgmt-Jump", kind="server", zone="z-management", x=1800, y=560, criticality="high",
            interfaces=[_routed("eth0", "10.50.30.20", 24)],
            services=[
                _svc("https", "internal", "strong", True, description="Jump host console"),
                _svc("ssh", "internal", "strong", description="Administrative jump host"),
            ],
        ),
        Device(
            id="dev-ids-mgmt", name="IDS-Mgmt", kind="ids", zone="z-management", x=1600, y=700,
            interfaces=[Interface(name="monitor0", mode="access", vlan=30)],
            notes="Mirrors VLAN 30 on Mgmt-SW.",
        ),
    ]

    project.links = [
        _link("lnk-01", "dev-internet", "eth0", "dev-edge-fw", "eth0", "WAN"),
        _link("lnk-02", "dev-edge-fw", "eth1", "dev-dmz-sw", "ge-0/0/1", "DMZ uplink"),
        _link("lnk-03", "dev-edge-fw", "eth2", "dev-core-fw", "eth2", "Transit"),
        _link("lnk-04", "dev-dmz-sw", "ge-0/0/2", "dev-web-srv", "eth0"),
        _link("lnk-05", "dev-dmz-sw", "ge-0/0/3", "dev-dns-srv", "eth0"),
        _link("lnk-06", "dev-dmz-sw", "ge-0/0/4", "dev-ids-dmz", "monitor0", "SPAN VLAN 10"),
        _link("lnk-07", "dev-core-fw", "eth0", "dev-users-sw", "ge-0/0/1", "Users uplink"),
        _link("lnk-08", "dev-core-fw", "eth1", "dev-servers-sw", "ge-0/0/1", "Servers uplink"),
        _link("lnk-09", "dev-core-fw", "eth3", "dev-mgmt-sw", "ge-0/0/1", "Management uplink"),
        _link("lnk-10", "dev-users-sw", "ge-0/0/2", "dev-ws-01", "eth0"),
        _link("lnk-11", "dev-users-sw", "ge-0/0/3", "dev-ws-02", "eth0"),
        _link("lnk-12", "dev-users-sw", "ge-0/0/4", "dev-ws-03", "eth0"),
        _link("lnk-13", "dev-users-sw", "ge-0/0/5", "dev-ids-users", "monitor0", "SPAN VLAN 20"),
        _link("lnk-14", "dev-servers-sw", "ge-0/0/2", "dev-app-srv", "eth0"),
        _link("lnk-15", "dev-servers-sw", "ge-0/0/3", "dev-db-srv", "eth0"),
        _link("lnk-16", "dev-servers-sw", "ge-0/0/4", "dev-file-srv", "eth0"),
        _link("lnk-17", "dev-servers-sw", "ge-0/0/5", "dev-ids-servers", "monitor0", "SPAN VLAN 25"),
        _link("lnk-18", "dev-mgmt-sw", "ge-0/0/2", "dev-admin-ws", "eth0"),
        _link("lnk-19", "dev-mgmt-sw", "ge-0/0/3", "dev-mgmt-jump", "eth0"),
        _link("lnk-20", "dev-mgmt-sw", "ge-0/0/4", "dev-ids-mgmt", "monitor0", "SPAN VLAN 30"),
    ]

    project.requirements = [
        _req("req-users-app", "Users reach the application portal", "dev-ws-01", "dev-app-srv", "https"),
        _req("req-users-dns", "Users resolve names", "dev-ws-01", "dev-dns-srv", "dns"),
        _req("req-public-web", "Public users reach the web portal", "dev-internet", "dev-web-srv", "https"),
        _req("req-admin-app", "Admins manage the application server over SSH", "dev-admin-ws", "dev-app-srv", "ssh"),
        _req("req-admin-db", "Admins manage the database over SSH", "dev-admin-ws", "dev-db-srv", "ssh"),
    ]
    return project


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


SAMPLES: list[dict[str, str]] = [
    {
        "id": "branch-flat",
        "name": "Branch Office - Flat Network",
        "summary": "Flat LAN, any-any firewall, no logging, no IDS. Weak posture, many findings.",
        "builder": "build_branch_flat",
    },
    {
        "id": "enterprise-dmz",
        "name": "Enterprise DMZ - Segmented Edge",
        "summary": "Default-deny edge with DMZ, guest and management zones; flat internal VLAN.",
        "builder": "build_enterprise_dmz",
    },
    {
        "id": "hardened-campus",
        "name": "Hardened Campus - Segmented",
        "summary": "Two firewalls, per-zone VLANs, IDS on every segment. Strong posture.",
        "builder": "build_hardened_campus",
    },
]

_BUILDERS: dict[str, Callable[[], Project]] = {
    "branch-flat": build_branch_flat,
    "enterprise-dmz": build_enterprise_dmz,
    "hardened-campus": build_hardened_campus,
}


def sample_projects() -> list[Project]:
    return [builder() for builder in _BUILDERS.values()]


def get_sample(sample_id: str) -> Project:
    builder = _BUILDERS.get(sample_id)
    if builder is None:
        raise ValueError(f"Unknown sample project: {sample_id}")
    return builder()
