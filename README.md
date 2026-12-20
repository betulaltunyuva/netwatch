<div align="center">

# 🛡️ NetWatch

### Real-Time Local Network Monitoring & Threat Detection Dashboard

NetWatch captures local network traffic, analyzes packet metadata, detects suspicious activity, and presents the results through a modern web dashboard.

<br>

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.8-1E90FF?style=for-the-badge)
![Socket.IO](https://img.shields.io/badge/Socket.IO-Real--Time-010101?style=for-the-badge&logo=socketdotio&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
[![Tests](https://img.shields.io/github/actions/workflow/status/betulaltunyuva/Netwatch/tests.yml?branch=main&style=for-the-badge&label=Tests&logo=githubactions&logoColor=white)](https://github.com/betulaltunyuva/Netwatch/actions/workflows/tests.yml)
[![Code style: Ruff](https://img.shields.io/badge/Code%20Style-Ruff-D7FF64?style=for-the-badge&logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![Version](https://img.shields.io/github/v/tag/betulaltunyuva/Netwatch?style=for-the-badge&label=Version&color=38BDF8)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)](LICENSE)

<br>

<img src="images/dashboard.png" width="820" alt="NetWatch Live Dashboard with packet counters, live data badge, a port scan alert and top source IPs">

<br>

**[✨ Features](#-key-features)** · **[📸 Screenshots](#-screenshots)** · **[⚡ Quick Start](#-quick-start)** · **[🚨 Detection Rules](#-detection-rules)** · **[🔐 Security](#-security-and-privacy)**

</div>

---

## 📖 About

NetWatch is a local network monitoring and lightweight threat detection application developed with Python, Flask, Scapy, Socket.IO, and SQLite.

The application captures IPv4, IPv6, and ARP packets visible to the computer, processes their metadata, stores historical records, and updates the dashboard in real time.

NetWatch also shows which domains devices connect to, identifies devices by name and manufacturer, and provides traffic history, advanced packet search, security alerts, data export, and automatic data retention.

If live packet capture cannot be started, the application detects the problem and switches to sample data mode so that the dashboard can still be explored.

> [!NOTE]
> NetWatch is designed for educational, cybersecurity learning, and portfolio purposes. It is not intended to replace a production-grade IDS or SIEM platform.

### At a Glance

| 📡 See | 🚨 Detect | 🛠️ Manage |
|---|---|---|
| Live traffic, per-minute history, devices with names and manufacturers, and the domains they visit | TCP and UDP port scans, SYN and ICMP floods, high DNS traffic, and ARP spoofing | Alert history, thresholds from a settings page, CSV and PCAP export, and automatic cleanup |

---

## ⚡ Quick Start

```bash
git clone https://github.com/betulaltunyuva/Netwatch.git
cd Netwatch
python -m venv venv
venv\Scripts\activate          # Linux or macOS: source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000**. Live capture usually needs administrator rights (and [Npcap](https://npcap.com/) on Windows); without them NetWatch starts in sample data mode, so you can still explore every page. See [Installation](#-installation) for details.

---

## 📌 Contents

- [Quick Start](#-quick-start)
- [Screenshots](#-screenshots)
- [Key Features](#-key-features)
- [Application Pages](#-application-pages)
- [How It Works](#%EF%B8%8F-how-it-works)
- [Domain Visibility and Device Identification](#-domain-visibility-and-device-identification)
- [Detection Rules](#-detection-rules)
- [Detection Accuracy](#-detection-accuracy)
- [Data Management](#-data-management)
- [Export Options](#-export-options)
- [Technologies](#%EF%B8%8F-technologies)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Running Tests](#-running-tests)
- [Security and Privacy](#-security-and-privacy)
- [Limitations](#%EF%B8%8F-limitations)
- [Future Improvements](#-future-improvements)
- [Versions](#-versions)
- [Author](#%E2%80%8D-author)
- [License](#-license)

---

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="images/domains.png" width="410" alt="Domains page with time range buttons, device and domain filters, summary cards and the top domains table with DNS, TLS and HTTP badges"></td>
    <td width="50%"><img src="images/devices.png" width="410" alt="Network Devices page listing devices with name, manufacturer, IP and MAC address, status, packet count and top domains"></td>
  </tr>
  <tr>
    <td align="center"><b>🌐 Domains</b> — which domains devices connect to, detected via DNS, TLS and HTTP</td>
    <td align="center"><b>🖥️ Network Devices</b> — device names, manufacturers and top domains</td>
  </tr>
  <tr>
    <td width="50%"><img src="images/alerts.png" width="410" alt="Alerts page with severity, type, status and text filters, summary cards and an alert history table including a UDP scan, with Mark as Seen buttons"></td>
    <td width="50%"><img src="images/settings.png" width="410" alt="Settings page with detection threshold fields, allowed ranges, the automatic cleanup period and Save and Reset buttons"></td>
  </tr>
  <tr>
    <td align="center"><b>🔔 Alerts</b> — alert history with filters and seen status</td>
    <td align="center"><b>⚙️ Settings</b> — detection thresholds and data retention, applied instantly</td>
  </tr>
  <tr>
    <td width="50%"><img src="images/history.png" width="410" alt="Traffic History with protocol totals, transferred data and a per-minute traffic chart"></td>
    <td width="50%"><img src="images/exports.png" width="410" alt="Data Export page with record counts, database size and packet CSV, alert CSV and PCAP download cards"></td>
  </tr>
  <tr>
    <td align="center"><b>🕒 Traffic History</b> — per-minute traffic chart and protocol totals</td>
    <td align="center"><b>📤 Data Export</b> — CSV and PCAP downloads, database size and cleanup</td>
  </tr>
</table>

<sub>The Live Dashboard is shown at the top. All screenshots use demo data: the devices, domains, alerts and traffic shown are fictional.</sub>

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 📡 Live Packet Capture | Captures IPv4, IPv6, and ARP packets with Scapy on a selectable network interface |
| ⚡ Real-Time Dashboard | Sends live traffic information every second using Flask-SocketIO |
| 📊 Protocol Statistics | Displays TCP, UDP, ICMP / ICMPv6, and total packet counts |
| 🕒 Traffic History | Analyzes traffic from the last 15 minutes, 1 hour, 6 hours, or 24 hours |
| 🔍 Advanced Packet Search | Filters stored packets by IP address, protocol, port, and time |
| 🌐 Domain Visibility | Shows which domains each device connects to, from DNS lookups, HTTPS server names (SNI), and HTTP Host headers |
| 🖥️ Device Identification | Names devices from DHCP and mDNS announcements and looks up the manufacturer from the MAC address (offline) |
| 🚨 Threat Detection | Detects TCP and UDP port scans, SYN floods (including spoofed sources), ICMP floods, high DNS traffic, and ARP spoofing |
| 🎯 Measured Accuracy | Labeled attack and normal-traffic scenarios measure every rule; your own PCAP captures can be replayed through the same rules |
| 🔔 Alert History | Filters past alerts by time, severity, type, and source, and marks them as seen; the menu shows the number of unseen alerts |
| ⚙️ Settings Page | Detection thresholds, trusted devices, and the retention period can be changed in the browser and take effect immediately |
| 💾 SQLite Storage | Stores packet metadata, alerts, and device information |
| 📤 CSV Export | Exports packet records and security alerts, protected against spreadsheet formula injection |
| 📦 PCAP Export | Exports recent raw packets for Wireshark analysis |
| 🧹 Data Retention | Deletes old records automatically every hour or manually from the Export page, then shrinks the database file |
| 🩺 Health Check | Capture runs in its own process and is restarted if it crashes; `/api/health` reports capture and database status for scripts and monitoring tools |
| 🔐 Local Security | Host validation, CSRF protection, and a strict Content-Security-Policy without inline scripts |
| 🧪 Automated Tests | 118 tests plus formatting, lint, and dependency vulnerability checks, run automatically with GitHub Actions |
| 📴 Offline Assets | Uses local Chart.js and Socket.IO files without CDN dependency |
| 🧾 Rotating Logs | Prevents unlimited log file growth |
| 🧪 Sample Mode | Provides demonstration data when live capture is unavailable |

---

## 🧭 Application Pages

| Page | Route | Purpose |
|---|---|---|
| Live Dashboard | `/` | Displays live statistics, alerts, top IPs, ports, recent domains, and recent packets |
| Traffic History | `/history` | Presents historical traffic per minute (empty minutes are shown as zero) |
| Packet Search | `/search` | Searches stored packet records using advanced filters |
| Network Devices | `/devices` | Lists local devices with name, manufacturer, status, packet count, and top domains |
| Domains | `/domains` | Shows top domains and per-device activity for the last hour, day, week, or month |
| Alerts | `/alerts` | Lists past security alerts with filters and lets you mark them as seen |
| Data Export | `/exports` | Downloads CSV and PCAP files, shows the database size, and manages data retention |
| Settings | `/settings` | Changes detection thresholds and the automatic cleanup period (gear icon in the menu) |

---

## ⚙️ How It Works

```mermaid
flowchart TD
    subgraph Capture[Capture process]
        NIC([Network interface]) --> Scapy[Scapy packet capture]
        Scapy --> Monitor[NetworkMonitor<br>live statistics]
        Monitor --> Detector[ThreatDetector<br>rule-based alerts]
        Monitor --> Names[Domains and<br>device names]
        Monitor --> Queue[Pending records]
        Detector --> Queue
        Names --> Queue
    end
    subgraph Web[Web process]
        API[Flask pages, JSON API<br>and /api/health]
        SocketIO[Flask-SocketIO]
        Settings[Settings page]
    end
    Queue -- batch write every second --> DB[(SQLite)]
    DB --> API
    Monitor -- live summary --> SocketIO
    Settings -. thresholds .-> Detector
    SocketIO --> Browser([Browser dashboard])
    API --> Browser
```

1. Packet capture runs in its own process, separate from the web server. Capture, detection, and database writes happen there; the web process asks it for the live summary and sends it new settings. If the capture process crashes, it is restarted (up to three times in ten minutes). Scapy captures packets visible to the selected network interface.
2. `NetworkMonitor` extracts packet metadata from IPv4, IPv6, and ARP packets.
3. Live TCP, UDP, ICMP, and total packet statistics are calculated.
4. `DomainExtractor` reads domain names and `device_identity` reads device name announcements from the packets.
5. `ThreatDetector` checks traffic against rule-based detection thresholds.
6. A background loop writes packets, alerts, devices, domains, and device names to SQLite in batches once per second, so slow disk access never blocks packet capture. If the database cannot be written for a long time, the oldest pending records are dropped to limit memory use and the dashboard reports how many were lost.
7. Flask provides web pages and JSON API endpoints. `create_app()` builds the application from a single configuration object, so nothing is opened or started just by importing a module.
8. Flask-SocketIO sends live updates to the dashboard.
9. Chart.js displays historical traffic information.
10. Export tools prepare packet CSV, alert CSV, and PCAP files.
11. Records older than the retention period are cleaned up automatically every hour.

---

## 🌐 Domain Visibility and Device Identification

### Which domains do devices connect to?

NetWatch reads domain names that are sent **without encryption** at the start of a connection. Page contents, full URLs, and passwords are never read or decrypted.

| Source | What is read | Example |
|---|---|---|
| DNS | The domain a device asks its DNS server to look up | `www.wikipedia.org` |
| TLS (HTTPS) | The Server Name Indication (SNI) in the TLS ClientHello | `github.com` |
| HTTP | The `Host` header of plain HTTP requests | `neverssl.com` |

Modern browsers send a large ClientHello that can be split across two TCP packets; NetWatch reassembles it so the server name is not missed. Reverse lookups (`*.arpa`) and local names (`*.local`) are ignored.

Visits are stored per device, domain, and hour, so the database does not grow with every request. The **Domains** page shows the top domains and which device connected to which domain, and can be filtered by device, text, and time range (1 hour to 30 days).

### Which device is this?

| Information | Source |
|---|---|
| Name | DHCP hostname that devices send when they join the network, or mDNS / Bonjour announcements (e.g. `Betuls-iPhone.local`) |
| Manufacturer | First half of the MAC address (OUI), looked up in the offline IEEE database bundled with Scapy — no internet request |
| Private MAC | Phones and laptops that use a randomized MAC address on each network are marked as *Private (randomized) MAC* |
| This computer | The computer running NetWatch is recognized by its own IPv4 and IPv6 addresses |

### What can NetWatch see?

On a normal home or office network, a computer only sees **its own traffic** and traffic that is broadcast to everyone. This means:

- **Device names and manufacturers** work for all devices, because DHCP, mDNS, and ARP messages are broadcast.
- **Domains** are shown for the computer running NetWatch. To see the domains of other devices, NetWatch must run where all traffic passes, for example on a router, a gateway, or a switch port with port mirroring.

Domains cannot be seen when a device uses DNS over HTTPS, Encrypted Client Hello (ECH), or QUIC (HTTP/3).

---

## 🚨 Detection Rules

NetWatch uses lightweight rule-based threat detection.

| Detection | Rule | Severity |
|---|---|---|
| Port Scan | 15 different TCP ports on the same device within 10 seconds | High |
| UDP Port Scan | 10 different UDP service ports (1–1023) on the same device within 10 seconds | High |
| SYN Flood | 100 SYN packets to the same service (IP and port) within 5 seconds, from one source or from at least 20 different (possibly spoofed) addresses | Critical |
| ICMP Flood | 50 ICMP requests within 10 seconds (replies and error messages are not counted) | High |
| High DNS Traffic | 100 DNS packets within 10 seconds | Medium |
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

Both IPv4 and IPv6 traffic is analyzed (ICMPv6 is counted as ICMP). The scan rules count ports per target device, so a program that connects to many different servers (a browser, a torrent client) is not a scan. The UDP rule counts only well-known service ports, so DNS replies and other answers sent to random high ports do not trigger it. Longer gaps between MAC changes are treated as normal DHCP address reassignment, not ARP spoofing. Rules use each packet's capture time, so a burst that is processed late is still judged by when it happened.

### Trusted Devices

Some devices are busy by design, for example a Pi-hole that forwards every DNS query in the house. Add them under **Trusted Devices** on the Settings page and the traffic volume and scan rules will not alert on them. ARP spoofing is still checked for trusted devices, because an attacker would impersonate exactly these.

### Custom Thresholds

The easiest way to change a threshold is the **Settings** page (gear icon in the menu). Each value is checked against an allowed range, saved in the local database, and applied immediately without restarting NetWatch. **Reset to Defaults** removes the saved values.

Thresholds can also be set with environment variables named `NETWATCH_<SETTING>`. A value saved on the Settings page takes priority over the environment variable.

```powershell
$env:NETWATCH_PORT_SCAN_PORT_LIMIT = "25"
$env:NETWATCH_SYN_FLOOD_PACKET_LIMIT = "200"
python app.py
```

| Setting | Default | Unit |
|---|---|---|
| `PORT_SCAN_WINDOW` | 10 | seconds |
| `PORT_SCAN_PORT_LIMIT` | 15 | ports |
| `UDP_SCAN_WINDOW` | 10 | seconds |
| `UDP_SCAN_PORT_LIMIT` | 10 | ports |
| `SYN_FLOOD_WINDOW` | 5 | seconds |
| `SYN_FLOOD_PACKET_LIMIT` | 100 | packets |
| `ICMP_FLOOD_WINDOW` | 10 | seconds |
| `ICMP_FLOOD_PACKET_LIMIT` | 50 | packets |
| `DNS_TRAFFIC_WINDOW` | 10 | seconds |
| `DNS_PACKET_LIMIT` | 100 | packets |
| `ALERT_COOLDOWN` | 30 | seconds |
| `ARP_SPOOF_WINDOW` | 300 | seconds |

Values must be positive integers. Invalid values are ignored and written to the log.

Per-IP detection state is cleaned up every 60 seconds, so memory usage stays stable during long monitoring sessions.

---

## 🎯 Detection Accuracy

The rules are measured, not just described. The [`evaluation/`](evaluation/) folder replays 18 labeled scenarios through the same packet pipeline as live capture, using the default thresholds: attacks modeled on nmap, hping3, arpspoof and a DNS tunnel, and normal traffic such as web browsing, QUIC video, a Windows PC joining the network, BitTorrent and a speed test.

| Metric | Result |
|---|---|
| Attacks detected | **8 / 9** |
| Normal scenarios with a false alarm (default settings) | **1 / 8** |
| Extra or wrongly attributed alerts during attacks | **0** |

The miss is a very slow nmap scan (one port every 15 seconds); the false alarm is a Pi-hole, which goes away once it is added to Trusted Devices. The first measurement found five problems in the rules, which are now fixed. See the [full results](evaluation/RESULTS.md) and [how the scenarios are built and what the numbers do not mean](evaluation/README.md).

```bash
python -m evaluation.evaluate                     # print the results
python -m evaluation.evaluate --replay my.pcap    # run your own capture through the rules
```

---

## 💾 Data Management

NetWatch stores the following packet metadata:

- Capture date and time
- Source and destination IP addresses (IPv4 and IPv6)
- Source and destination ports
- Network protocol
- Packet length

It also stores:

- Security alert type, severity, message, source IP, and whether it has been marked as seen
- Detected device IP and MAC address
- First-seen and last-seen timestamps
- Packet count per device
- Device name and where it was learned (DHCP or mDNS)
- Domains visited per device and hour, with the number of lookups and connections

Packet and alert records are written to SQLite in batches by a background loop. Device packet counts are updated while packets are saved, so the Devices page loads quickly even with a large database.

### Database Upgrades

The database records its schema version inside the file (`PRAGMA user_version`). When a newer NetWatch starts, it upgrades the database step by step with the migrations in [`migrations.py`](migrations.py):

- **A backup comes first.** Before an existing database is changed, a copy is saved to `data/backups/` (the newest three are kept).
- **Each step is all or nothing.** A step and its version number are written in one transaction, so a failed step leaves the database exactly as it was.
- **No downgrades.** A database created by a newer NetWatch is not opened; NetWatch stops with a clear message instead of risking the data.
- **Databases from before versioning** (any schema since September 2026) are recognized and upgraded too. The tests upgrade a copy of every earlier schema, with data, and check that the result matches a new database.

### Data Retention

Old data is removed in two ways:

- **Automatically:** once per hour, records older than the retention period (default: 30 days) are deleted. The period is set on the Settings page or with `NETWATCH_RETENTION_DAYS`; `0` disables automatic cleanup.
- **Manually:** from the Data Export page, keeping the latest 7, 30, 90, or 365 days.

Each cleanup removes old packet, alert, and domain records, and devices that have not been seen during the retention period. After a manual cleanup the database file is compacted (`VACUUM`), so the freed space goes back to the disk; the Data Export page shows the size before and after.

---

## 📤 Export Options

### Packet CSV

Packet CSV files contain capture time, source and destination IP addresses, source and destination ports, protocol, and packet length.

A maximum of 50,000 packet records can be exported at once.

### Security Alert CSV

Security alert CSV files contain alert time, alert type, severity, source IP address, and alert message.

A maximum of 10,000 alert records can be exported at once.

### PCAP

NetWatch can export up to 5,000 recent raw packets captured during the current application session.

PCAP files can be opened and analyzed using applications such as Wireshark.

---

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python | Core application language |
| Flask | Web application and API routes |
| Flask-SocketIO | Real-time dashboard updates |
| Scapy | Network packet capture and analysis |
| SQLite | Local data storage |
| HTML / CSS | Dashboard structure and responsive dark interface |
| JavaScript | Dynamic tables, filtering, and API requests |
| Chart.js | Historical traffic visualization |
| unittest | Automated application testing |
| GitHub Actions | Continuous integration (Python 3.10 and 3.12) |

---

## 📁 Project Structure

<details>
<summary><b>Show the file tree</b></summary>

```text
Netwatch/
├── .github/
│   ├── dependabot.yml         # Weekly dependency and GitHub Actions updates
│   └── workflows/
│       ├── tests.yml          # CI: lint, format check, and tests on every push
│       └── security.yml       # pip-audit on every push and every Monday
│
├── alert_manager.py           # Alert filters and seen status
├── app.py                     # create_app(), routes, health check, security, live update loop
├── capture_process.py         # Runs packet capture in its own process
├── config.py                  # All settings, read from NETWATCH_* variables
├── database.py                # SQLite connection, history, cleanup
├── migrations.py              # Versioned schema upgrades with backups
├── detector.py                # Rule-based threat detection
├── device_identity.py         # Device names, manufacturers, private MACs
├── device_manager.py          # Local device tracking
├── domain_extractor.py        # Domain names from DNS, TLS SNI, and HTTP
├── domain_manager.py          # Domain visit storage and queries
├── export_manager.py          # CSV and PCAP export
├── logger.py                  # Rotating log configuration
├── packet_search.py           # Packet search filters
├── settings_manager.py        # Settings page: validation, storage, defaults
├── sniffer.py                 # Packet capture and live statistics
├── pyproject.toml             # Version, dependencies, Ruff settings
├── requirements.txt           # Exact versions to install
├── requirements-dev.txt       # Development tools (Ruff, pip-audit)
├── CHANGELOG.md
├── README.md
│
├── evaluation/
│   ├── scenarios.py           # Labeled attack and normal-traffic scenarios
│   ├── evaluate.py            # Replays scenarios or a PCAP, writes the report
│   ├── RESULTS.md             # Latest results
│   └── README.md              # Method and limits of the measurement
│
├── images/                    # README screenshots
│
├── static/
│   ├── style.css
│   ├── js/
│   │   ├── common.js          # Shared helpers for all pages
│   │   └── ...                # One script per page
│   └── vendor/
│       ├── chart.umd.min.js
│       ├── socket.io.min.js
│       ├── LICENSE-chart.js.md
│       └── LICENSE-socket.io-client.txt
│
├── templates/
│   ├── _navigation.html
│   ├── index.html
│   ├── history.html
│   ├── search.html
│   ├── devices.html
│   ├── domains.html
│   ├── alerts.html
│   ├── exports.html
│   └── settings.html
│
└── tests/
    ├── support.py             # Temporary database and test app helpers
    ├── test_alerts.py
    ├── test_app.py
    ├── test_capture_process.py
    ├── test_database.py
    ├── test_detector.py
    ├── test_device_identity.py
    ├── test_domains.py
    ├── test_evaluation.py
    ├── test_hardening.py
    ├── test_isolation.py
    ├── test_migrations.py
    ├── fixtures/schemas/      # Database schemas of earlier versions
    ├── test_release.py
    ├── test_settings.py
    └── test_sniffer.py
```

</details>

The virtual environment, SQLite database and its backups, logs, cache files, and generated PCAP files are excluded from Git.

---

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/betulaltunyuva/Netwatch.git
cd Netwatch
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

#### Windows PowerShell

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks the script, run this first:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

#### Windows Command Prompt

```cmd
venv\Scripts\activate
```

#### Linux or macOS

```bash
source venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Start NetWatch

```bash
python app.py
```

### 6. Open the Dashboard

The terminal shows the address when the application starts:

```text
http://127.0.0.1:5000
```

Press `Ctrl + C` in the terminal to stop the application.

### 🪟 Windows Packet Capture

> [!TIP]
> If the dashboard shows **Sample Data**, live capture could not start. The steps below usually fix it.

Live network capture may require:

- Running VS Code or the terminal as Administrator
- Installing a compatible packet capture driver such as [Npcap](https://npcap.com/)
- Allowing Python through the Windows firewall when requested

If packet capture cannot start (for example, Npcap is missing or permissions are insufficient), NetWatch detects the failure within one second and switches to sample data mode. If capture stops later while the application is running, the dashboard shows the error and the data mode changes to **Unavailable**.

---

## 🔧 Configuration

NetWatch is configured with environment variables:

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_INTERFACE` | Scapy default | Network interface to capture from, e.g. `Wi-Fi`, `Ethernet`, `eth0` |
| `NETWATCH_PORT` | `5000` | Port of the local web dashboard |
| `NETWATCH_RETENTION_DAYS` | `30` | Records older than this are deleted automatically every hour (`0` disables it, max `365`) |
| `NETWATCH_DATA_DIR` | `data/` | Folder where the SQLite database is stored |
| `NETWATCH_LOG_DIR` | `logs/` | Folder where the rotating log file is written |
| `NETWATCH_SECRET_KEY` | Random per run | Fixed Flask secret key |
| `NETWATCH_DEBUG` | `0` | Set to `1` to enable Flask debug mode |
| `NETWATCH_CAPTURE_PROCESS` | `1` | Set to `0` to capture packets inside the web server process instead of a separate process |
| `NETWATCH_<SETTING>` | See [Custom Thresholds](#custom-thresholds) | Detection thresholds |

Example for Windows PowerShell:

```powershell
$env:NETWATCH_INTERFACE = "Wi-Fi"
$env:NETWATCH_PORT = "8080"
python app.py
```

Available interface names can be listed with:

```bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

### Health Check

`http://127.0.0.1:5000/api/health` reports whether NetWatch is working. It returns HTTP `200` when everything is fine (`"status": "ok"`) or usable with warnings (`"degraded"`, for example sample data instead of live capture), and HTTP `503` with `"status": "error"` when packet capture is not running or the database cannot be read.

```json
{
  "status": "ok",
  "version": "1.1.0",
  "problems": [],
  "warnings": [],
  "capture": { "mode": "live", "total_packets": 54, "seconds_since_last_packet": 0.0,
               "process": { "separate": true, "running": true, "restarts": 0 } },
  "database": { "ok": true, "schema_version": 2, "expected_schema_version": 2 }
}
```

Scripts and monitoring tools can check it, for example:

```powershell
(Invoke-WebRequest http://127.0.0.1:5000/api/health).Content
```

---

## 🧪 Running Tests

Run all automated tests with:

```bash
python -m unittest discover -s tests -v
```

Expected result:

```text
Ran 118 tests

OK
```

Every test uses its own temporary folder, so the tests never touch `data/netwatch.db` or `logs/`. This is enforced in three ways:

- The database has no default location: opening it before `configure_database()` (or `create_app()`) raises an error instead of silently using the real file.
- A test imports every module in a fresh Python process and checks that no database, log file, or global monitor is created.
- On GitHub Actions the build fails if a `data/` or `logs/` folder exists after the tests.

The tests run automatically on GitHub Actions for every push and pull request, together with formatting and lint checks.

To run the same code checks locally:

```bash
pip install -r requirements-dev.txt
ruff format --check .
ruff check .
pip-audit -r requirements.txt     # known vulnerabilities in dependencies
```

<details>
<summary><b>What the tests cover</b></summary>

| Area | Covered Behavior |
|---|---|
| Web application | Pages, JSON API endpoints, security headers, Host header validation, CSRF protection of the cleanup, alert, and settings endpoints, templates without inline scripts |
| Database | Packet search, CSV export, device tracking, retention cleanup, database compaction and size, device packet counters, filling empty history minutes |
| Database upgrades | New databases get the latest version, every earlier schema upgrades with its data to the same schema as a new database, backups, rollback of a failed step, refusing newer databases, the unseen-alerts index |
| Threat detection | TCP and UDP port scans (without false alarms from DNS replies or many servers), SYN floods from one or spoofed sources, ICMP floods without counting replies, DNS traffic, ARP spoofing, trusted devices, thresholds from environment variables, memory cleanup |
| Detection accuracy | Every evaluation scenario has its expected result, attacks raise only the expected alert, saved PCAPs replay with the same alerts |
| Packet capture | Sample mode, batch database writes, capture failure detection, malformed packets, IPv6 and ICMPv6 processing, ICMP replies and errors, detection by capture time, ARP alerts, collecting domains and device names |
| Domain visibility | Domain validation, TLS SNI parsing, split ClientHello reassembly, HTTP Host header, DNS queries, aggregation, filters, cleanup |
| Alerts | Time, severity, type, status, and text filters, marking alerts as seen, migration of older databases |
| Capture process | Capture runs in a separate process, settings reach it, its log lines reach the main log, a crashed process is restarted with its settings, stopping ends it; the health check for live, sample, stopped capture and an unreadable database |
| Isolation | No files opened on import, no default database, separate detector per app, configuration from environment variables |
| Release | The version is the same in the code, `pyproject.toml`, and the changelog; pinned requirements match the project dependencies; CI installs tools from the requirements files |
| Settings | Saving, range validation, applying to the running detector, keeping values after restart, reset to environment or defaults, trusted device validation and storage |
| Hardening | CSV formula injection, batch device writes outside the capture thread, pending record limit |
| Device identification | Manufacturer lookup, private MAC detection, DHCP and mDNS hostnames, device names on the Devices page, this computer |

</details>

---

## 🔐 Security and Privacy

- The application listens only on `127.0.0.1`.
- Requests are accepted only with a `127.0.0.1` or `localhost` Host header. This blocks DNS rebinding attacks that would otherwise let a malicious website read local NetWatch data.
- Endpoints that change data (cleanup, marking alerts as seen, and saving settings) accept only JSON requests from the local dashboard, which blocks cross-site request forgery (CSRF).
- Socket.IO connections are restricted to local application addresses.
- A strict Content-Security-Policy header allows pages to load only local script and style files and connect only to the local server. Inline scripts are not allowed, which limits the impact of cross-site scripting (XSS).
- Text values in CSV exports that start with `=`, `+`, `-`, or `@` are prefixed with `'`, so spreadsheet programs do not run them as formulas.
- Additional browser security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) are enabled.
- A random secret key is generated on every run unless `NETWATCH_SECRET_KEY` is provided.
- Packet metadata, device names, and domain history are stored only locally in SQLite and old records are deleted automatically.
- Domain history shows which websites devices visit. Monitor only networks you own or are authorized to monitor, and inform the people who use them.
- Recent raw packets are kept only in memory for session-based PCAP export.
- Log rotation prevents unlimited log file growth.
- The SQLite database and generated capture files are excluded from Git.
- Dependencies are pinned and checked for known vulnerabilities with `pip-audit` on every push and once a week. Dependabot opens pull requests for new versions of Python packages and GitHub Actions.

---

## ⚠️ Limitations

- NetWatch can only analyze traffic visible to the computer and network interface.
- Administrator or root permissions may be required for packet capture.
- Encrypted traffic payloads are not decrypted.
- Threat detection is rule-based and may produce false positives. The [measured results](evaluation/RESULTS.md) come from modeled traffic, not real captures.
- Advanced attacks may not be detected, including very slow scans and scans that touch only a few ports on each of many devices.
- Packet capture runs in Python with Scapy, which can miss packets on very busy networks (roughly thousands of packets per second). NetWatch is suited to home and lab networks, not high-speed links.
- Device discovery currently supports IPv4 devices only.
- Domains of other devices are only visible when NetWatch runs on a router, gateway, or mirrored switch port.
- Domains are not visible for DNS over HTTPS, Encrypted Client Hello (ECH), and QUIC (HTTP/3) traffic.
- Devices with a private (randomized) MAC address cannot be matched to a manufacturer.
- Raw packets used for PCAP export are cleared when the application restarts.
- The application is intended for local and educational use.

---

## 🔮 Future Improvements

Ideas for the next versions:

- More detection rules (network sweeps across many devices, suspicious ports)
- Evaluation with real recorded attack captures in addition to modeled traffic
- IPv6 device discovery
- Domain CSV export
- Recognizing more device types (e.g. NetBIOS names, DHCP vendor class)
- Desktop or email notifications for critical alerts
- Docker support
- Authentication and a production server if the dashboard is exposed to a network

---

## 📝 Versions

NetWatch follows [Semantic Versioning](https://semver.org/). Each release is tagged in Git (for example `v1.0.0`), and the changes are listed in the [changelog](CHANGELOG.md). The running version is printed when NetWatch starts.

---

## 👩‍💻 Author

**Betül Altunyuva** · Software Engineering Student

[![GitHub](https://img.shields.io/badge/GitHub-betulaltunyuva-181717?style=flat-square&logo=github)](https://github.com/betulaltunyuva)

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">

Developed for learning, network analysis, and cybersecurity practice.

⭐ If you find the project useful, consider giving it a star.

</div>
