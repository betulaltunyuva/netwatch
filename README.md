<div align="center">

<img src="images/banner.svg" alt="NetWatch: see every packet on your network, and catch the ones that should not be there" width="100%">

<br>
<br>

**A local network monitor that captures traffic, recognizes your devices and the domains they visit, and warns you about port scans, network sweeps, floods and ARP spoofing in real time.**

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

**[✨ Features](#-features)** · **[📸 Screenshots](#-screenshots)** · **[🧠 How It Works](#%EF%B8%8F-how-it-works)** · **[🏗️ Architecture](#%EF%B8%8F-architecture)** · **[🚨 Detection](#-detection-rules)** · **[🚀 Install](#-installation)** · **[🔐 Security](#-security-and-privacy)** · **[📚 Docs](docs/README.md)**

<br>

<img src="images/dashboard.png" width="820" alt="NetWatch Live Dashboard with packet counters, live data badge, a port scan alert, the desktop notification button and top source IPs">

<sub>The Live Dashboard updates every second. All screenshots use demo data: the devices, domains, alerts and traffic shown are fictional.</sub>

</div>

<br>

<table align="center">
<tr>
<td align="center" width="20%"><h2>15 / 15</h2>attacks detected<br><sub>in labeled scenarios</sub></td>
<td align="center" width="20%"><h2>11</h2>detection rules<br><sub>including slow scans, a learning rule and new devices</sub></td>
<td align="center" width="20%"><h2>3</h2>domain sources<br><sub>DNS · TLS SNI · HTTP</sub></td>
<td align="center" width="20%"><h2>334</h2>automated tests<br><sub>Python and JavaScript, ~90% coverage</sub></td>
<td align="center" width="20%"><h2>0</h2>cloud services<br><sub>data stays local; email alerts are optional</sub></td>
</tr>
</table>

> [!NOTE]
> NetWatch is built for learning, home and lab networks, and portfolio purposes. It is not a replacement for a production IDS or SIEM. Monitor only networks you own or are allowed to monitor.

---

## 📖 About

<img src="images/logo.svg" align="right" width="130" alt="NetWatch logo">

Most people have no idea what is happening on their own network: which devices are connected, where they talk to, and whether something is scanning them right now. Professional tools such as Wireshark show every byte but explain little, and full IDS platforms are heavy to set up.

**NetWatch sits in between.** It captures the IPv4, IPv6 and ARP packets your computer can see, names the devices behind them, shows which domains they connect to, and checks the traffic against measured detection rules. It also learns how much traffic each device usually sends and warns when one suddenly behaves very differently, or when a device it has never seen joins the network. Everything appears on a live web dashboard, and every record is stored locally in SQLite.

If live capture cannot start (for example, without administrator rights), NetWatch says so and switches to sample data, so every page can still be explored.

<br clear="right">

---

## ⚡ Quick Start

On Windows, one command sets everything up and opens the dashboard:

```powershell
git clone https://github.com/betulaltunyuva/Netwatch.git
cd Netwatch
.\start.cmd
```

`start.cmd` (which can also be double-clicked) runs [`start.ps1`](start.ps1): it creates the virtual environment on the first run, installs the packages only when `requirements.txt` changes, checks Npcap, starts NetWatch and opens the browser. `.\start.cmd -Elevate` starts it with administrator rights, `-Port 5050` picks another port, `-NoBrowser` keeps the browser closed. `.\start.cmd -Install` starts NetWatch automatically whenever you sign in to Windows ([details](docs/configuration.md#start-automatically-at-sign-in)); `-Uninstall` undoes it.

On Linux or macOS, `./start.sh` does the same (`./start.sh --sudo` for live capture, which needs root there; `--port`, `--no-browser` and `--check` work as above).

To do it by hand:

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000**. Live capture usually needs administrator rights (and [Npcap](https://npcap.com/) on Windows); see [Installation](#-installation) for details.

---

## ✨ Features

<table>
  <tr>
    <td width="50%" valign="top">

### 📡 See your network
- **Live dashboard** with TCP, UDP and ICMP counters, top IPs and ports, updated every second
- **Device list** with names from DHCP and mDNS, manufacturers from the MAC address, and private MAC detection
- **Domains** each device connects to, from DNS, HTTPS server names (SNI) and HTTP Host headers
- **Traffic history** per minute for the last 15 minutes up to 24 hours
- **Packet search** by IP, protocol, port and time

</td>
    <td width="50%" valign="top">

### 🚨 Catch suspicious traffic
- **TCP and UDP port scans** per target device
- **Network sweeps** that probe many local devices (`nmap -sn`, ping sweeps, worms)
- **Slow scans and sweeps** that wait between probes (`nmap -T1`), without mistaking a router refreshing its devices for one
- **SYN floods**, including floods from spoofed addresses
- **ICMP floods** (replies and errors are not counted)
- **High DNS traffic**, a sign of tunneling or malware
- **ARP spoofing** of the router or other devices, and its IPv6 form (**NDP spoofing**)
- **New devices** joining the network, recognized by MAC address
- **Unusual traffic:** learns how much each device usually sends and catches, for example, a camera that joins a botnet
- **Measured accuracy** with labeled attack and normal scenarios, and replay of your own PCAP files

</td>
  </tr>
  <tr>
    <td width="50%" valign="top">

### 🛠️ Stay in control
- **Settings page** for thresholds, trusted devices (per rule) and data retention, applied without a restart
- **Alert history** with filters and a "mark as seen" status; the menu shows unseen alerts
- **Daily summary** at a set time by email or phone: alerts, new devices and the busiest devices of the last 24 hours
- **Alert snooze**: silence a known false alarm from one device, of one type, or both for 1 hour to 7 days; it is still recorded but does not notify
- **CSV and PCAP export** of packets, alerts and domain activity, ready for spreadsheets and Wireshark
- **Automatic cleanup** of old records, then the database file is compacted
- **Health check** at `/api/health` for scripts and monitoring tools
- **Desktop, email and phone notifications** for critical alerts (phone: ntfy, Discord or Slack), with test buttons; email and summary settings can be changed on the Settings page, while passwords stay in environment variables
- **Optional password** for computers shared with other people

</td>
    <td width="50%" valign="top">

### 🧪 Built to last
- **Separate capture process** that is restarted if it crashes
- **Versioned database migrations** with a backup before every upgrade
- **334 tests** (Python and JavaScript), about 90% coverage, and type checking with mypy
- **Measured performance:** 3,000 to 7,000 packets/s processing on a laptop, every page under 0.6 s with a million stored packets
- **CI on every push:** formatting, lint, types, tests, coverage and a weekly dependency vulnerability scan
- **Local-only by design:** Host checks, CSRF protection and a strict Content-Security-Policy

</td>
  </tr>
</table>

---

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="images/domains.png" width="410" alt="Domains page with time range buttons, device and domain filters, summary cards and the top domains table with DNS, TLS and HTTP badges"></td>
    <td width="50%"><img src="images/devices.png" width="410" alt="Network Devices page listing devices with name, manufacturer, IP and MAC address, status, packet count, usual traffic and top domains"></td>
  </tr>
  <tr>
    <td align="center"><b>🌐 Domains</b> — which domains devices connect to, detected via DNS, TLS and HTTP</td>
    <td align="center"><b>🖥️ Network Devices</b> — device names, manufacturers and top domains</td>
  </tr>
  <tr>
    <td width="50%"><img src="images/alerts.png" width="410" alt="Alerts page with severity, type, status and text filters, summary cards and an alert history table including a UDP scan, with Mark as Seen and Snooze buttons, and an active snooze"></td>
    <td width="50%"><img src="images/settings.png" width="410" alt="Settings page with detection threshold fields including the slow scan limits, allowed ranges, trusted devices limited to some rules, the automatic cleanup period, Save and Reset buttons, and the Notifications box with the alert level, email server, recipients and daily summary time form, a note that the password stays in an environment variable, and the test buttons"></td>
  </tr>
  <tr>
    <td align="center"><b>🔔 Alerts</b> — alert history with filters, seen status and snooze</td>
    <td align="center"><b>⚙️ Settings</b> — thresholds, trusted devices per rule, data retention and a test email</td>
  </tr>
  <tr>
    <td width="50%"><img src="images/history.png" width="410" alt="Traffic History with protocol totals, transferred data and a per-minute traffic chart"></td>
    <td width="50%"><img src="images/exports.png" width="410" alt="Data Export page with record counts, database size and packet CSV, alert CSV and domain activity CSV download cards"></td>
  </tr>
  <tr>
    <td align="center"><b>🕒 Traffic History</b> — per-minute traffic chart and protocol totals</td>
    <td align="center"><b>📤 Data Export</b> — CSV and PCAP downloads, database size and cleanup</td>
  </tr>
</table>

<sub>The Live Dashboard is shown at the top. All screenshots use demo data.</sub>

---

## 🧭 Application Pages

| Page | Route | Purpose |
|---|---|---|
| Live Dashboard | `/` | Displays live statistics, alerts, top IPs, ports, recent domains, and recent packets |
| Traffic History | `/history` | Presents historical traffic per minute (empty minutes are shown as zero) |
| Packet Search | `/search` | Searches stored packet records using advanced filters |
| Network Devices | `/devices` | Lists local IPv4 and IPv6 devices with name, manufacturer, status, packet count, usual traffic, and top domains |
| Domains | `/domains` | Shows top domains and per-device activity for the last hour, day, week, or month |
| Alerts | `/alerts` | Lists past security alerts with filters and lets you mark them as seen |
| Data Export | `/exports` | Downloads packet, alert and domain CSV files and PCAP, shows the database size, and manages data retention |
| Settings | `/settings` | Changes detection thresholds, trusted devices and the automatic cleanup period (gear icon in the menu) |
| Sign In | `/login` | Asks for the password, only when `NETWATCH_PASSWORD` is set |

---

## ⚙️ How It Works

### From packet to alert

```mermaid
sequenceDiagram
    autonumber
    participant N as Network interface
    participant C as Capture process<br/>Scapy + ThreatDetector
    participant D as SQLite
    participant W as Web process<br/>Flask + Socket.IO
    participant B as Browser

    N->>C: Packet (IPv4, IPv6 or ARP)
    C->>C: Read metadata, domain and device name
    C->>C: Check the detection rules
    C->>D: Write packets, alerts, devices and domains (once per second)
    W->>C: Ask for the live summary (every second)
    C-->>W: Counters, top IPs, recent alerts
    W-->>B: Live update over Socket.IO
    B->>W: Open a page (history, devices, domains, alerts)
    W->>D: Query
    W-->>B: Page and JSON data
```

- **Capture runs in its own process.** Scapy captures packets, `ThreatDetector` checks them against the rules, and domains and device names are read from the packets. If the capture process crashes, it is restarted.
- **Database writes are batched** once per second, so slow disk access never blocks packet capture.
- **The web process** serves the pages, the JSON API, and `/api/health`, and sends live updates to the dashboard every second with Flask-SocketIO.
- **Old records** are deleted automatically every hour; the database is upgraded with versioned migrations and backed up before each upgrade.

---

## 🏗️ Architecture

```mermaid
flowchart TB
    NIC(["📶 Network interface"])

    subgraph Capture["📡 Capture process"]
        direction LR
        SC["Scapy<br/>AsyncSniffer"] --> NM["NetworkMonitor<br/>live statistics"]
        NM --> TD["ThreatDetector<br/>rules + learned device traffic"]
        NM --> NI["Domains and<br/>device names"]
    end

    DB[("🗄️ SQLite<br/>versioned schema")]

    subgraph Web["🌐 Web process"]
        direction LR
        FL["Flask<br/>pages · JSON API · /api/health"]
        IO["Flask-SocketIO<br/>live updates"]
        ST["Settings page"]
    end

    BR(["🖥️ Browser dashboard"])

    NIC --> Capture
    Capture -- "batch write every second" --> DB
    Web -. "pipe: live summary, health, PCAP, new settings" .-> Capture
    DB --> Web
    Web --> BR
```

### Data model

| Table | Purpose |
|---|---|
| `packets` | Capture time, source and destination IP and port, protocol, and length of every packet |
| `alerts` | Alert type, severity, message, source IP, time, and whether it has been marked as seen |
| `devices` | Local devices with IP and MAC address, first and last seen, packet count, and name with its source (DHCP or mDNS) |
| `domain_visits` | One row per device, domain, and hour with the source (DNS, TLS, HTTP) and the number of hits |
| `settings` | Detection thresholds, trusted devices, retention period and notification settings saved on the Settings page (never passwords), the day of the last daily summary |
| `alert_snoozes` | Snoozed devices and alert types with the time the snooze ends |
| `device_baselines` | How many packets each device usually sends per minute, learned for unusual traffic alerts, so learning survives a restart |

Packet, alert, and domain tables are indexed by time and address. The schema version is stored in the file (`PRAGMA user_version`), and the database is backed up before every upgrade. More: [Architecture](docs/architecture.md) · [Data, Upgrades and Exports](docs/data.md)

---

## 🚨 Detection Rules

| Detection | Rule | Severity |
|---|---|---|
| Port Scan | 15 different TCP ports on the same device within 10 seconds | High |
| UDP Port Scan | 10 different UDP service ports (1–1023) on the same device within 10 seconds | High |
| SYN Flood | 100 SYN packets to the same service (IP and port) within 5 seconds, from one source or from at least 20 different (possibly spoofed) addresses | Critical |
| ICMP Flood | 50 ICMP requests to the same device within 10 seconds (replies and error messages are not counted) | High |
| High DNS Traffic | 100 DNS packets within 10 seconds | Medium |
| Network Sweep | 20 different local devices probed by one source within 15 seconds (ARP, ping, TCP SYN, or UDP) | High |
| Slow Port Scan | 30 different TCP ports on the same device within 15 minutes, for scans too slow for the rule above (`nmap -T1`) | Medium |
| Slow Network Sweep | 30 local addresses that did not answer, probed by one source within 10 minutes | Medium |
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| New Device | A device with a MAC address never seen on the network joins, after the device list has existed for 30 minutes | Medium (Low for private MAC addresses) |
| Unusual Traffic | After learning a device for 60 active minutes: it sends 5 times its usual amount and at least 1,000 packets in a minute, and fewer than a quarter of them are answered | Medium |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

The scan, flood, DNS and ARP rules use fixed limits. **New Device** answers the question "who just joined my network?": devices are recognized by MAC address, so a device whose IP address changes is not new. It stays quiet during the first 30 minutes, when every device is new to NetWatch. **Unusual Traffic** learns each local device instead: a camera that usually sends 10 packets a minute is unusual at 1,000, a laptop is not. The reply condition separates downloads and backups (two-way traffic) from floods (one-way). Both IPv4 and IPv6 traffic is analyzed. Busy devices such as a Pi-hole can be marked as **Trusted Devices** for only the rules they need (for example `192.168.1.2 dns`), and every threshold can be changed on the **Settings** page without restarting. See [Detection Rules](docs/detection.md) for how each rule avoids common false alarms.

---

## 🎯 Detection Accuracy

The rules are measured, not just described. The [`evaluation/`](evaluation/) folder replays 29 labeled scenarios through the same packet pipeline as live capture, using the default thresholds: attacks modeled on nmap, hping3, fping, arpspoof, parasite6, an SMB worm, a DNS tunnel and a camera joining a botnet, and normal traffic such as web browsing, QUIC video, a Windows PC joining the network, BitTorrent, a speed test, a router refreshing its devices, a smart home hub, a large game download and a cloud backup.

| Metric | Result |
|---|---|
| Attacks detected | **15 / 15** |
| Normal scenarios with a false alarm (default settings) | **1 / 14** |
| Extra or wrongly attributed alerts during attacks | **0** |
| Attacks detected inside busy normal traffic | **14 / 15** |
| False alarms when all normal traffic runs at once | **0** |

The two very slow scans (one port every 15 seconds, one device every 3 seconds) are caught by the slow scan rules after about 7 minutes and 90 seconds, while a router refreshing 35 devices with ARP stays quiet because its devices answer; the false alarm is a Pi-hole, which goes away once it is trusted for DNS traffic only. A camera that joins a botnet after an hour of normal traffic is caught by the learning rule in 20 seconds, while a laptop downloading a game update and a NAS uploading a backup stay quiet. Real networks do not take turns, so the normal scenarios are also replayed all at once (19,131 packets over 66 minutes) with each attack inside them: there are no false alarms, and 14 of 15 attacks are caught exactly as fast as alone. The miss is the very slow host discovery, whose addresses are mostly live devices that answer, so they are not counted; a slow sweep of the whole subnet is still caught. The first measurement found five problems in the rules, which are now fixed. See the [full results](evaluation/RESULTS.md) and [how the scenarios are built and what the numbers do not mean](evaluation/README.md).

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

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Packet capture | Scapy (AsyncSniffer), Npcap on Windows |
| Backend | Python 3.10+, Flask, Flask-SocketIO, multiprocessing |
| Storage | SQLite with WAL mode and versioned migrations |
| Frontend | HTML, CSS, JavaScript, Chart.js, Socket.IO client (bundled, no CDN) |
| Quality | unittest, coverage, mypy, Ruff, Node.js test runner (no npm packages) |
| CI and security | GitHub Actions, pip-audit, Dependabot |

---

## 📁 Project Structure

```text
Netwatch/
├── app.py                  # create_app() and run(): starts capture and the web server
├── routes/                 # Pages and API: traffic, alerts, settings, data, health, sign-in
├── live.py                 # Live update loop: saves records, sends updates and notifications
├── capture_process.py      # Runs packet capture in its own process
├── sniffer.py              # Packet capture (NetworkMonitor)
├── capture/                # Its parts: saving records in batches, health and live statistics
├── detector.py             # Rule-based threat detection (ThreatDetector)
├── detection/              # The rules: scans, floods and unusual traffic, ARP spoofing
├── trusted_devices.py      # Trusted devices and the rules they may break
├── baseline.py             # Learns each device's usual traffic (unusual traffic alerts)
├── auth.py                 # Optional password, sign-in limits
├── snooze_manager.py       # Alert snooze: rules, expiry, matching
├── summary.py              # Daily summary of the last 24 hours
├── notifier.py             # New alerts to the dashboard and every notification channel
├── notification_settings.py # Notification settings from the Settings page, secrets from the environment
├── channels.py             # Notification channels: batching, limits, background sending
├── mailer.py               # Email: settings, messages, SMTP
├── push.py                 # Phone notifications: ntfy, Discord, Slack, JSON
├── domain_extractor.py     # Domains from DNS, TLS SNI, and HTTP
├── device_identity.py      # Device names, manufacturers, private MACs
├── database.py             # SQLite connection, history, cleanup
├── migrations.py           # Versioned schema upgrades with backups
├── *_manager.py            # Alerts, devices, domains, exports, settings
├── packet_search.py        # Packet search filters
├── config.py               # Settings from NETWATCH_* variables, version
├── evaluation/             # Labeled scenarios, PCAP replay, accuracy and performance
├── templates/  static/     # Pages, styles, scripts, bundled Chart.js and Socket.IO
├── tests/                  # Python tests, old database schemas, js/ page script tests
├── docs/                   # Detailed documentation
├── start.ps1  start.cmd    # One-command setup and start on Windows
├── start.sh                # The same on Linux and macOS
└── pyproject.toml          # Version, dependencies, Ruff, mypy, coverage
```

The full file tree is in [docs/architecture.md](docs/architecture.md#project-structure).

---

## 🚀 Installation

> [!TIP]
> `.\start.cmd` on Windows and `./start.sh` on Linux or macOS do steps 2 to 6 for you (see [Quick Start](#-quick-start)). The steps below are the manual way.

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

- Running VS Code or the terminal as Administrator, or starting with `.\start.cmd -Elevate`
- Installing a compatible packet capture driver such as [Npcap](https://npcap.com/)
- Allowing Python through the Windows firewall when requested

`start.cmd` says before starting if Npcap is missing or the window has no administrator rights.

If packet capture cannot start (for example, Npcap is missing or permissions are insufficient), NetWatch detects the failure within one second and switches to sample data mode. If capture stops later while the application is running, the dashboard shows the error and the data mode changes to **Unavailable**.

---

## 🔧 Configuration

The most common settings, as environment variables:

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_INTERFACE` | Scapy default | Network interface to capture from, e.g. `Wi-Fi`, `Ethernet`, `eth0` |
| `NETWATCH_PORT` | `5000` | Port of the local web dashboard |
| `NETWATCH_RETENTION_DAYS` | `30` | Records older than this are deleted automatically (`0` disables it) |
| `NETWATCH_PASSWORD` | not set | If set, every page asks for this password first |
| `NETWATCH_SMTP_HOST`, `NETWATCH_EMAIL_TO` | not set | Email for critical alerts (see [Notifications](docs/configuration.md#notifications)) |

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
python -m unittest discover -s tests -v    # 313 Python tests
node --test tests/js/*.test.js             # 18 JavaScript tests (Node.js, no npm packages)
ruff format --check . && ruff check .      # formatting and lint
mypy                                       # type check
python -m evaluation.benchmark             # performance with a million stored packets
```

Tests never touch `data/netwatch.db` or `logs/`; every test uses its own temporary folder. Code comments and docstrings are written in Turkish, the developer's native language; names, messages, the interface and the documentation are in English. GitHub Actions runs all checks, test coverage (minimum 85 %), and a weekly dependency vulnerability scan.

More: [Development](docs/development.md) — coverage, type hints, what the tests cover, and how to release a version

---

## 🔐 Security and Privacy

| | Protection |
|---|---|
| 🏠 **Local only** | Listens on `127.0.0.1` and accepts only `127.0.0.1` or `localhost` Host headers, which blocks DNS rebinding attacks from malicious websites. Socket.IO connections are limited to the local dashboard. |
| 🔑 **Optional password** | With `NETWATCH_PASSWORD`, pages, the API and live updates need a sign-in. Five wrong passwords lock the sign-in for a minute; the session cookie is `HttpOnly` and `SameSite=Strict`. |
| 🛡️ **Browser protections** | Data-changing endpoints accept only JSON from the local dashboard (CSRF protection). A strict Content-Security-Policy without inline scripts limits XSS, together with `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy`. |
| 📄 **Safe exports** | CSV values that start with `=`, `+`, `-` or `@` are prefixed with `'`, so spreadsheet programs do not run them as formulas. |
| 🔒 **Your data stays yours** | Packet metadata, device names and domain history are stored only in the local SQLite file and deleted automatically after the retention period. Raw packets for PCAP export are kept only in memory. Nothing leaves the computer unless you turn on email or phone notifications, which send only the alert text over an encrypted connection; notification addresses are treated as secrets. |
| 📦 **Dependencies** | Pinned versions, checked with `pip-audit` on every push and every week. Dependabot proposes updates. |

> [!IMPORTANT]
> Domain history shows which websites devices visit. Monitor only networks you own or are authorized to monitor, and inform the people who use them.

---

## ⚠️ Limitations

- NetWatch can only analyze traffic visible to the computer and network interface.
- Administrator or root permissions may be required for packet capture.
- Encrypted traffic payloads are not decrypted.
- Threat detection may produce false positives. The [measured results](evaluation/RESULTS.md) come from modeled traffic, not real captures; run `python -m evaluation.evaluate --replay` on a capture of your own network to see how it behaves there.
- Advanced attacks may not be detected, including scans slower than the slow scan rules (fewer than 30 ports in 15 minutes, or 30 addresses in 10 minutes), sweeps that only probe addresses that answer, and sweeps of internet addresses (only local devices are counted).
- An Apple TV or HomePod can answer for sleeping Macs with its own MAC address (Bonjour Sleep Proxy), which can look like ARP or NDP spoofing.
- Unusual traffic alerts need an hour of learning per device and count packets, not bytes. Data theft by upload gets replies like a normal backup, so it is not reported.
- Packet capture runs in Python with Scapy. NetWatch processed 3,000 to 7,000 packets per second on a laptop in the [performance measurement](docs/performance.md); a download that fills a 100 Mbit/s line is faster than that, so some packets are missed. It is suited to home and lab networks, not high-speed links.
- IPv6 devices are found by their local addresses (`fe80::`, `fd00::`); their global internet addresses are not listed.
- Domains of other devices are only visible when NetWatch runs on a router, gateway, or mirrored switch port.
- Domains are not visible for DNS over HTTPS, Encrypted Client Hello (ECH), and QUIC (HTTP/3) traffic.
- Devices with a private (randomized) MAC address cannot be matched to a manufacturer.
- Raw packets used for PCAP export are cleared when the application restarts.
- Desktop notifications appear only while the Live Dashboard is open in a browser tab; email alerts work without it.
- The dashboard runs on the web server built into Flask-SocketIO (Werkzeug), which is meant for development. This is a deliberate choice: NetWatch listens only on `127.0.0.1` for one person, and the server needs no extra package for live updates. Do not expose it to a network or put it behind a public proxy.
- The application is intended for local and educational use.

---

## 🗺️ Roadmap

- [x] Live capture with IPv4, IPv6 and ARP
- [x] Domain visibility and device identification
- [x] Settings page with trusted devices
- [x] Detection accuracy measured with labeled scenarios and PCAP replay
- [x] Versioned database migrations with backups
- [x] Capture in a separate process and a health check
- [x] Type hints, mypy and coverage in CI
- [x] Network sweep detection (one source probing many devices)
- [x] Learned per-device traffic (unusual traffic alerts)
- [x] Optional password
- [x] JavaScript tests and a performance benchmark
- [x] Domain CSV export
- [x] IPv6 device discovery
- [x] Desktop and email notifications for critical alerts
- [x] One-command start on Windows, Linux and macOS
- [x] New device alerts and slow scan detection
- [x] Phone notifications (ntfy, Discord, Slack)
- [x] Notification settings on the Settings page (secrets stay in environment variables)
- [x] Alert snooze
- [x] Start automatically at sign-in on Windows
- [x] Daily summary by email or phone
- [ ] Evaluation with real recorded attack captures
- [ ] Docker image

---

## 📝 Versions

NetWatch follows [Semantic Versioning](https://semver.org/). Each release is tagged in Git (for example `v1.5.0`), and the changes are listed in the [changelog](CHANGELOG.md). The running version is printed when NetWatch starts.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

## 👩‍💻 Developer

<div align="center">

<img src="images/logo.svg" width="90" alt="NetWatch logo">

**Betül Altunyuva**

Software Engineering Student · Cybersecurity and AI applications

<a href="https://betulaltunyuva.github.io/"><img src="https://img.shields.io/badge/Portfolio-0284C7?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Portfolio"></a>
<a href="https://www.linkedin.com/in/bet%C3%BCl-altunyuva-1a2230295"><img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZmlsbD0iI2ZmZiIgZD0iTTIwLjQ1IDIwLjQ1aC0zLjU2di01LjU3YzAtMS4zMy0uMDMtMy4wNC0xLjg1LTMuMDQtMS44NSAwLTIuMTQgMS40NS0yLjE0IDIuOTR2NS42N0g5LjM1VjloMy40MXYxLjU2aC4wNWMuNDgtLjkgMS42NC0xLjg1IDMuMzctMS44NSAzLjYgMCA0LjI3IDIuMzcgNC4yNyA1LjQ2djYuMjh6TTUuMzQgNy40M2EyLjA2IDIuMDYgMCAxIDEgMC00LjEzIDIuMDYgMi4wNiAwIDAgMSAwIDQuMTN6TTcuMTIgMjAuNDVIMy41NlY5aDMuNTZ2MTEuNDV6Ii8+PC9zdmc+" alt="LinkedIn"></a>
<a href="https://github.com/betulaltunyuva"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>

<br>
<br>

### 🛡️ Watch your network. Understand your traffic. Catch what does not belong.

⭐ If you find the project useful, consider giving it a star.

</div>
