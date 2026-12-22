# NETFORGE

**Network security simulation and validation workstation for Linux.**

NETFORGE is a desktop application for designing network topologies, simulating security
scenarios against an abstract model of the network, finding architectural weaknesses, and
validating defensive changes before they reach production. It combines the hands-on topology
workflow of a network design tool with evidence-backed red/blue security analysis, what-if
comparison and reports.

Built with Python and PySide6 (Qt 6). The interface follows a restrained, Japanese-minimalist
engineering aesthetic: deep black, charcoal, neutral grey and muted gold reserved for active
states and highlights.

> **Safety scope.** The simulation engine is an abstract, non-destructive model. It reasons
> over devices, interfaces, VLANs, routes and policies, and emits synthetic events. It never
> sends packets, scans hosts, or touches real networks. There is no live-lab integration in
> this version.

---

## Screenshots

Real captures of NETFORGE 0.1.0 running on Linux with the bundled sample projects
(1500 × 950, rendered by the offscreen Qt platform with DejaVu fonts).

### Overview

![NETFORGE Overview view showing posture gauges, severity distribution and top findings](docs/screenshots/overview.png)

*Overview of the “Branch Office - Flat Network” sample: inventory counts, Red/Blue posture gauges, findings by severity and quick actions.*

### Network Designer

![NETFORGE Network Designer with the Edge-FW firewall selected in the context inspector](docs/screenshots/designer.png)

*Network Designer: topology canvas, device palette and context inspector. The selected edge firewall is deliberately weak (default allow, no logging, no inspection) — the kind of misconfiguration the analysis engine looks for.*

### Security Analysis (what-if comparison)

![NETFORGE Security Analysis showing a Blue Team what-if comparison after a rule change](docs/screenshots/analysis-whatif.png)

*Security Analysis, Blue Team what-if on the “Enterprise DMZ - Segmented Edge” sample: after disabling the broad `ALLOW-INTERNAL-EGRESS` rule on `Edge-FW`, posture rises from 89 to 91, one finding is resolved and eight exfiltration paths are no longer available.*

### Security Simulation

![NETFORGE Security Simulation showing a ransomware propagation scenario with attack paths and synthetic events](docs/screenshots/simulation.png)

*Security Simulation: the “Ransomware Propagation” scenario on the Branch Office sample. Selecting an attack path highlights its route on the canvas and filters the synthetic events table.*

### Findings

![NETFORGE Findings view showing a finding with evidence, risk scoring and remediation](docs/screenshots/findings.png)

*Findings: evidence from the model and simulation, risk score breakdown, affected devices and recommended remediation for an over-permissive firewall rule.*

### Reports

![NETFORGE Reports view showing the in-app preview of a combined report](docs/screenshots/reports.png)

*Reports: in-app preview of a combined Red + Blue report after running a scenario; the same report exports to self-contained HTML or JSON.*

---

## Features

| Area | What it does |
| --- | --- |
| **Overview** | Project summary, Red/Blue posture gauges, severity distribution, top findings, zones and quick actions. |
| **Network Designer** | Interactive topology canvas with a device palette: routers, switches, firewalls, servers, workstations, virtual segments, access points and IDS sensors. Drag to arrange, connect two devices through their interfaces, configure everything in the context inspector. **Undo / Redo** (`Ctrl+Z` / `Ctrl+Shift+Z`) covers every model edit, including moves, add/delete, inspector changes and rule edits. |
| **Security Analysis** | Run the analysis engine and switch between the **Red Team** (exposure, reachable paths) and **Blue Team** (segmentation, policies, logging, monitoring) perspectives on the same model. Includes a what-if comparison against a captured baseline. Baselines can be saved by name in the local database and loaded again later. |
| **Security Simulation** | Six predefined, non-destructive scenarios (perimeter breach, lateral movement, ransomware propagation, data exfiltration, management-plane access, insider recon sweep). Shows attack paths, the route on the canvas, synthetic events, and a step-by-step trace player. |
| **Findings** | Filterable, searchable list of findings with severity, risk score, affected devices and segments, model/simulation evidence, risk breakdown, why it matters, and remediation. |
| **Reports** | Generate a report scoped to Combined, Red Team or Blue Team, preview it in the app, and export self-contained HTML, JSON or PDF. |
| **Settings** | Saved projects (SQLite), sample projects, JSON import/export, preferences and known limitations. |

Topology model: zones (with trust 0–100), devices, interfaces (`routed`, `access`, `trunk`
with VLAN/trunk VLANs), links, services (HTTPS, HTTP, DNS, SMTP, SSH, FTP, Telnet, SMB, RDP,
SQL, LDAP, SNMP, VNC), firewall/router rules with first-match evaluation, NAT rules
(DNAT / SNAT), stateful or stateless firewall policy, static routes, VLAN records, and
legitimate connectivity requirements.

---

## Installation (Linux)

NETFORGE targets Arch Linux and other modern distributions. It needs Python 3.10+ and
PySide6. Only one third-party dependency is used: `PySide6`.

### Arch Linux

```bash
sudo pacman -S --needed python python-pip python-pyside6
git clone https://github.com/0x7f3a/NETFORGE.git
cd NETFORGE
python -m venv --system-site-packages .venv   # optional, reuses the system PySide6
source .venv/bin/activate
pip install -e . --no-deps
netforge                                       # or: python -m netforge
```

Without a virtual environment you can run it directly after the package install:

```bash
python -m netforge
```

### Debian / Ubuntu

```bash
sudo apt install python3 python3-venv python3-pip libgl1 libegl1 libxkbcommon0 libxkbcommon-x11-0 libxcb-cursor0 fonts-dejavu-core
git clone https://github.com/0x7f3a/NETFORGE.git
cd NETFORGE
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
netforge
```

`libxcb-cursor0` is required by the Qt 6.5+ xcb platform plugin on many distributions. On
minimal systems without OpenGL/EGL libraries, Qt fails to import; install `libgl1` and
`libegl1` (Debian/Ubuntu) or `mesa` (Arch).

### Run without installing

```bash
python -m netforge
# or open a project file directly:
python -m netforge path/to/project.json
# verbose logging to stderr:
python -m netforge --verbose
```

The core engine (topology model, reachability, simulation, analysis, storage and reporting)
uses only the Python standard library, so it also runs with the system Python, without Qt:

```bash
python3 -m unittest discover -s tests -v
```

---

## Using NETFORGE

1. **Start.** NETFORGE opens the most recently saved project, or the *Branch Office – Flat
   Network* sample on first launch. The top bar shows the current project, an `UNSAVED`
   marker when there are local changes, the analysis status, and the Analyze / Run scenario /
   Save actions.
2. **Design.** Open **Network Designer**. Pick a device type in the left palette and click
   the canvas to place it; drag devices to arrange them; use **Connect** and click two
   devices to link them through free interfaces. Select any device or link to edit it in the
   inspector: name, zone, interfaces (IP/prefix or access/trunk VLANs), services, static
   routes, firewall rules, NAT rules, default action, inspection and stateful tracking.
   Use **Zones & VLANs** and **Requirements** in the designer header for project-wide
   structure. **Undo** and **Redo** (or `Ctrl+Z` / `Ctrl+Shift+Z`) step back and forward
   through model edits.
3. **Analyze.** The security analysis runs automatically after every change (debounced and
   in a worker thread) and can be re-run at any time with **Analyze** (`F5`). The bottom
   panel keeps the activity log, synthetic events and the textual analysis output.
4. **Simulate.** In **Simulation**, pick a scenario card, optionally override the entry
   point, and run it. Select an attack path to highlight it on the canvas and filter the
   event table; use **Trace path** to play the synthetic events in order.
5. **What-if.** In **Analysis**, click **Set baseline**. Change firewall rules, segmentation
   or device configuration, and let the analysis re-run. The what-if panel shows posture
   change, resolved and introduced findings, risk changes, paths closed or opened, and
   whether legitimate connectivity requirements broke or were restored. **Save baseline …**
   stores the captured baseline under a name with the saved project; pick a saved baseline
   and click **Use as baseline** to compare against it later.
6. **Findings.** Review evidence, risk breakdown and remediation. **Locate on map** jumps to
   the Designer and highlights the affected devices.
7. **Reports.** Choose a scope, **Generate report**, then save it as HTML, JSON or PDF.
8. **Save.** `Ctrl+S` stores the project in the local SQLite database. JSON export/import is
   available from the project menu (top-left) and Settings.

### Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+N` / `Ctrl+S` | New project / Save project |
| `Ctrl+Z` / `Ctrl+Shift+Z` (or `Ctrl+Y`) | Undo / redo the last model edit |
| `F5` / `F6` | Run analysis / Run the selected scenario |
| `Ctrl+1` … `Ctrl+7` | Switch views (Overview, Designer, Analysis, Simulation, Findings, Reports, Settings) |
| `F` / `+` / `-` | Fit topology, zoom in, zoom out (Designer, when the canvas has focus) |
| `Del` / `Esc` | Delete selection / cancel the active canvas tool |

The NETFORGE mark at the top of the left rail toggles the navigation rail between expanded
and compact icon-only modes.

---

## Sample projects

All samples are plain data built in code, validated cleanly, and analysed by the same engines
as user projects. Posture values are what the bundled engine produces on this version.

| Sample | Description | Devices | Red Team | Blue Team | Findings |
| --- | --- | --- | --- | --- | --- |
| **Branch Office – Flat Network** (`branch-flat`) | Flat VLAN, any-any firewall rule, no logging, no IDS. | 10 | 0 / 100 (F) | 57 / 100 (C) | 18 |
| **Enterprise DMZ – Segmented Edge** (`enterprise-dmz`) | Default-deny edge firewall with DMZ, guest and management zones; flat internal VLAN and an unlogged broad egress rule. | 18 | 55 / 100 (C) | 89 / 100 (A) | 13 |
| **Hardened Campus – Segmented** (`hardened-campus`) | Two firewalls, per-zone VLANs, IDS on every segment, least-privilege rules. | 21 | 91 / 100 (A) | 98 / 100 (A) | 4 |

A quick what-if exercise on *Enterprise DMZ*: set a baseline, disable `ALLOW-INTERNAL-EGRESS`
on `Edge-FW`, re-run the analysis. Blue Team posture rises 89 → 91, one low finding is
resolved, eight server-to-Internet egress paths close, and no legitimate requirement breaks.
On *Hardened Campus*, disabling `ALLOW-USERS-APP` on `Core-FW` breaks the legitimate
requirement *"Users reach the application portal"* — the what-if panel reports it as
`BROKEN`.

---

## How it works

### Architecture

```
netforge/
  __main__.py            python -m netforge
  core/                  pure Python, no Qt imports — deterministic and unit-testable
    models.py            zones, VLANs, interfaces, services, devices, links, rules, routes,
                         requirements, project validation, JSON serialisation, factories
    reachability.py      packet-state BFS over the topology; routing, VLAN bridging,
                         firewall/router policy (first match, default action), inspection,
                         logging, IDS monitoring
    simulation.py        scenario catalogue, entry/target resolution, attack paths with
                         risk and control flags, deterministic synthetic events
    analysis.py          finding generators, requirements, control validation, red/blue
                         metrics, posture, AnalysisBundle, what-if comparison
    findings.py          Finding model, risk scoring, severity, posture scoring, grades
    samples.py           three built-in sample topologies
    storage.py           SQLite project store + settings, JSON import/export
    reporting.py         report data model, JSON and self-contained HTML renderers
  ui/                    PySide6 layer
    app.py               QApplication setup and entry point
    main_window.py       shell and controller: top bar, views, bottom panel, workers,
                         project lifecycle, logging bridge
    theme.py             palette, fonts, Qt stylesheet
    glyphs.py            custom QPainter-drawn icons and device glyphs (no external assets)
    widgets.py           nav rail, logo, badges, stat tiles, posture gauge, severity bar…
    canvas.py            QGraphicsScene/View topology canvas (drag, place, connect, delete,
                         path highlighting, flags, zoom, fit)
    inspector.py         context-sensitive project/device/link configuration panel
    dialogs.py           new project, connect link, zones & VLANs, requirements
    workers.py           QThread-based FunctionWorker
    views/               overview, designer, analysis, simulation, findings, reports, settings
tests/                   unittest suites for model, reachability, simulation, analysis,
                         storage and reporting
```

### Reachability engine

`ReachabilityEngine.find_path(src, dst, service)` performs a breadth-first search over
abstract *packet states* `(device, ingress interface, VLAN)`:

* **Switches, hubs, virtual segments and access points** bridge frames at layer 2. Access
  ports carry one VLAN, trunk ports carry the allowed VLAN set; the search stays inside the
  VLAN's layer-2 domain.
* **Routers and firewalls** route between directly connected subnets and static routes
  (longest-prefix match). Firewalls always filter traffic through their rule list; routers
  filter only when rules are configured.
* **Policy evaluation** is first-match over enabled rules: source/destination zones, source/
  destination CIDRs, service list and protocol. If no rule matches, the device default
  action applies (firewalls default to deny unless configured otherwise; routers without
  rules pass traffic).
* **NAT** rules on routers and firewalls are evaluated first-match. DNAT rewrites the
  destination address (one published public IPv4 address to an internal host) before the
  policy lookup, so rules see the translated destination. SNAT rewrites the
  source address when a flow leaves the egress interface; an empty translate target uses
  the egress interface address. Path traces show `DNAT a→b` and `SNAT a→b`.
* **Stateful return traffic.** After a forward flow is allowed, the engine checks that the
  reply can follow the flow back through every policy device. A firewall with **Stateful**
  tracking permits the reply of an established connection. A stateless firewall (or a router
  ACL) must allow the reply direction with an explicit rule; otherwise the flow is reported
  as blocked at that device with a "return traffic denied" reason.
* **IDS sensors** are passive. A sensor monitors the VLAN(s) of its neighbour switch or hub;
  a flow is *monitored* when it crosses a monitored layer-2 domain, *logged* when a rule
  with logging (or a device with logging) handles it, and *inspected* when it passes a
  firewall with inspection enabled.
* Zones with trust ≤ 10 are **untrusted** (the Internet anchor). Workstations in zones with
  trust < 70 are potential **footholds** for the lateral/ransomware scenarios.

### Scenarios and synthetic events

Six scenarios are defined in `simulation.py`: `perimeter-breach`, `lateral-movement`,
`ransomware`, `data-exfiltration`, `mgmt-exposure` and `insider-sweep`. The first five are
run by the analysis; all six can be run on demand from the Simulation view. A scenario
resolves entry devices and (entry, target, service) pairs from the model, runs the
reachability engine on each pair, and builds an `AttackPath` with hops, block point, control
flags and a path risk score. Deterministic synthetic events (`attempt`, `control`, `alert`,
`success`, `blocked`) with relative timestamps (`T+mm:ss`) are generated for every path, in
the order of evaluation and severity. Nothing is executed outside the model.

### Findings, risk and posture

Findings are always derived from the model and the simulation runs — never invented.
Definitions live in `analysis.py`; every finding carries the evidence that triggered it.

* **Risk score (0–100)** = base score for the weakness class + modifiers (public exposure,
  missing inspection, no IDS monitoring, weak/cleartext authentication, target
  criticality, …), clamped to 0–100. Each finding lists its arithmetic in the risk
  breakdown.
* **Severity** from the final score: critical ≥ 80, high ≥ 60, medium ≥ 40, low ≥ 20,
  otherwise info.
* **Posture** for a perspective = 100 − Σ deductions, where each finding contributes
  `weight × (0.6 + 0.4 × risk / 100)` with weights critical 16, high 9, medium 5, low 2.5,
  info 0.5, capped at 84 when any critical finding is present. Grades: A ≥ 85, B ≥ 70,
  C ≥ 55, D ≥ 40, F < 40.
* **Red / Blue** share one model, one simulation run set and one finding pool. Each finding
  declares the perspective(s) where it is surfaced: Red Team shows exposure, attack paths and
  reachable weakness; Blue Team shows policy, segmentation, logging and monitoring
  effectiveness. Findings marked `both` (e.g. an any-any firewall rule) appear in both.
* **Finding identity** `CODE-<sha1(fingerprint)[:6]>` is stable across runs so what-if
  comparison can diff findings, flows and requirements between a baseline and the current
  analysis.

### Storage

* Projects and application settings are stored in SQLite at
  `$XDG_DATA_HOME/netforge/netforge.db` (default `~/.local/share/netforge/netforge.db`).
  Override the location with the `NETFORGE_DB` environment variable.
* Named what-if baselines live in a `baselines` table tied to their project. A baseline
  stores the project snapshot at capture time; on load the deterministic analysis is re-run
  on that snapshot. Deleting a project removes its baselines.
* Export/import uses a readable JSON document containing the full project (zones, VLANs,
  devices, interfaces, services, rules, NAT rules, routes, links, requirements).

---

## Tests

```bash
python3 -m unittest discover -s tests -v     # core only, no Qt needed
# or, inside the virtual environment:
.venv/bin/python -m unittest discover -s tests -v
```

56 tests cover:

* `test_models.py` — zones/trusts, device defaults, IP/VLAN helpers, sample validity,
  serialisation round-trip (including NAT rules and stateful options), validation of broken
  configurations.
* `test_reachability.py` — explicit allow rules, default-deny blocks, service restrictions,
  inspection/logging/IDS flags, layer-2 bridging, broad egress rule removal, DNAT
  publishing, SNAT translation, stateless return-traffic blocking and reverse rules,
  unknown devices.
* `test_simulation.py` — scenario catalogue, determinism, event ordering/types, metrics,
  foothold selection (guest vs. high-trust workstations), entry override, result round-trip.
* `test_analysis.py` — sample postures/counts, evidence completeness of every finding,
  red/blue perspective overlap, metrics, control validation, what-if diffs (resolved,
  introduced, closed paths, broken requirements, no-change diff).
* `test_storage_reporting.py` — SQLite CRUD, saved baselines (CRUD, project cascade), JSON
  export/import, typed settings, report scopes, JSON validity, self-contained HTML
  escaping, NAT / stateful fields in reports, Qt-friendly preview rendering with topology
  inventory, file writing.

The GUI was exercised in an offscreen Qt session (all views rendered, simulation run, trace
playback, report generation, baseline/what-if flow including saved baselines, undo/redo,
NAT/stateful inspector editing, PDF export, save) during development; it is not part of the
automated test suite.

---

## Limitations of this version

These are also listed in the application (Settings → About) and in every generated report.

* Simulation runs on an abstract network model. It does not send packets or execute attacks
  against real systems. There is no live-lab integration.
* Routers and firewalls use connected subnets and static routes. Dynamic routing protocols
  are not modelled. Reachability is evaluated one flow at a time on a static snapshot.
* NAT is modelled as first-match address translation on routers and firewalls: DNAT
  matches one published IPv4 address per rule and rewrites the destination before the
  policy lookup; SNAT rewrites the source on egress. Port translation, NAT pools, VPN
  tunnels and inspection of encrypted payloads are not modelled. VLAN enforcement is evaluated only on links and switch ports that exist in the
  model; misconfiguration that is not represented in the model cannot be assessed.
* A stateful firewall permits reply traffic for an established flow; a stateless firewall or
  router ACL must allow the reply direction with an explicit rule. Return routing is
  assumed to follow the forward path in reverse.
* A service is assumed to listen on every enabled routed interface of its host unless it is
  bound to one interface.
* Only flows to modelled services are evaluated. Unmodelled assets, services and controls
  cannot be assessed.
* Scenarios are predefined and deterministic; there is no free-form adversary modelling.
* Risk scoring and posture weights are a transparent heuristic, not a formal standard (no
  CVSS or NIST mapping).
* The local SQLite database is a single-user store; there is no collaboration, version
  history or merge. Undo/redo history is kept in memory for the open session.
* Reports are generated from the in-app model in HTML, JSON and PDF; scheduled reports are
  not included.
* Linux only (Qt 6 xcb/wayland). No Windows or macOS packaging is provided.

---

## License

MIT — see [LICENSE](LICENSE).
