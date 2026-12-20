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
[![Checked with mypy](https://img.shields.io/badge/mypy-checked-2A6DB2?style=for-the-badge&logo=python&logoColor=white)](docs/development.md#type-hints)
[![Version](https://img.shields.io/github/v/tag/betulaltunyuva/Netwatch?style=for-the-badge&label=Version&color=38BDF8)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)](LICENSE)

<br>

<img src="images/dashboard.png" width="820" alt="NetWatch Live Dashboard with packet counters, live data badge, a port scan alert and top source IPs">

<br>

**[✨ Features](#-key-features)** · **[📸 Screenshots](#-screenshots)** · **[⚡ Quick Start](#-quick-start)** · **[🚨 Detection Rules](#-detection-rules)** · **[🔐 Security](#-security-and-privacy)** · **[📚 Docs](docs/README.md)**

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
- [Detection Rules](#-detection-rules)
- [Detection Accuracy](#-detection-accuracy)
- [Domains and Devices](#-domains-and-devices)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Development](#-development)
- [Security and Privacy](#-security-and-privacy)
- [Limitations](#%EF%B8%8F-limitations)
- [Future Improvements](#-future-improvements)
- [Versions](#-versions)
- [Author](#%E2%80%8D-author)
- [License](#-license)

📚 Detailed documentation is in the [`docs/`](docs/README.md) folder.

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
| 🧪 Automated Tests | 130 tests with about 90 % coverage, plus formatting, lint, type (mypy), and dependency vulnerability checks, run automatically with GitHub Actions |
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

- **Capture runs in its own process.** Scapy captures packets, `ThreatDetector` checks them against the rules, and domains and device names are read from the packets. If the capture process crashes, it is restarted.
- **Database writes are batched** once per second, so slow disk access never blocks packet capture.
- **The web process** serves the pages, the JSON API, and `/api/health`, and sends live updates to the dashboard every second with Flask-SocketIO.
- **Old records** are deleted automatically every hour; the database is upgraded with versioned migrations and backed up before each upgrade.

More: [Architecture](docs/architecture.md) · [Data, Upgrades and Exports](docs/data.md)

---

## 🚨 Detection Rules

| Detection | Rule | Severity |
|---|---|---|
| Port Scan | 15 different TCP ports on the same device within 10 seconds | High |
| UDP Port Scan | 10 different UDP service ports (1–1023) on the same device within 10 seconds | High |
| SYN Flood | 100 SYN packets to the same service (IP and port) within 5 seconds, from one source or from at least 20 different (possibly spoofed) addresses | Critical |
| ICMP Flood | 50 ICMP requests within 10 seconds (replies and error messages are not counted) | High |
| High DNS Traffic | 100 DNS packets within 10 seconds | Medium |
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

Both IPv4 and IPv6 traffic is analyzed. Busy devices such as a Pi-hole can be marked as **Trusted Devices**, and every threshold can be changed on the **Settings** page without restarting. See [Detection Rules](docs/detection.md) for how each rule avoids common false alarms.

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

## 🌐 Domains and Devices

- **Domains** are read from DNS lookups, the server name in HTTPS connections (TLS SNI), and HTTP `Host` headers. Page contents, full URLs, and passwords are never read or decrypted.
- **Device names** come from DHCP and mDNS announcements; **manufacturers** are looked up offline from the MAC address.
- On a normal network a computer sees only its own traffic and broadcasts: names and manufacturers work for all devices, but domains are shown for the computer running NetWatch unless it runs on a router, gateway, or mirrored switch port.

More: [Domain Visibility and Device Identification](docs/domains-and-devices.md)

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

The most common settings, as environment variables:

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_INTERFACE` | Scapy default | Network interface to capture from, e.g. `Wi-Fi`, `Ethernet`, `eth0` |
| `NETWATCH_PORT` | `5000` | Port of the local web dashboard |
| `NETWATCH_RETENTION_DAYS` | `30` | Records older than this are deleted automatically (`0` disables it) |

```powershell
$env:NETWATCH_INTERFACE = "Wi-Fi"
python app.py
```

`http://127.0.0.1:5000/api/health` reports whether capture and the database are working (HTTP `200` or `503`), for scripts and monitoring tools.

More: [all variables and the health check](docs/configuration.md)

---

## 🧪 Development

```bash
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v    # 130 tests
ruff format --check . && ruff check .      # formatting and lint
mypy                                       # type check
```

Tests never touch `data/netwatch.db` or `logs/`; every test uses its own temporary folder. GitHub Actions runs all checks, test coverage (minimum 85 %), and a weekly dependency vulnerability scan.

More: [Development](docs/development.md) — coverage, type hints, what the tests cover, and how to release a version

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
