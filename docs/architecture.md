# Architecture

[← Back to the README](../README.md) · [All documentation](README.md)

## How It Works

```mermaid
flowchart TD
    subgraph Capture[Capture process]
        NIC([Network interface]) --> Scapy[Scapy packet capture]
        Scapy --> Monitor[NetworkMonitor<br>live statistics]
        Monitor --> Detector[ThreatDetector<br>rules and learned device traffic]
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
5. `ThreatDetector` checks traffic against the detection rules and each device's learned usual traffic.
6. A background loop writes packets, alerts, devices, domains, and device names to SQLite in batches once per second, so slow disk access never blocks packet capture. If the database cannot be written for a long time, the oldest pending records are dropped to limit memory use and the dashboard reports how many were lost.
7. Flask provides web pages and JSON API endpoints. `create_app()` builds the application from a single configuration object, so nothing is opened or started just by importing a module.
8. Flask-SocketIO sends live updates to the dashboard.
9. Chart.js displays historical traffic information.
10. Export tools prepare packet CSV, alert CSV, and PCAP files.
11. Records older than the retention period are cleaned up automatically every hour.

## Capture Process

Packet capture, detection, and database writes run in a child process started by `capture_process.py`. The web process talks to it over a pipe:

| Request | Answer |
|---|---|
| `summary` | Live dashboard data, sent to the browser every second |
| `health` | Capture state for `/api/health` |
| `pcap` | Recent raw packets as a PCAP file |
| `apply_settings` | New thresholds and trusted devices from the Settings page |

- Both sides offer the same `Monitor` interface (a `typing.Protocol`), so the web application does not need to know whether capture runs in-process or in a separate process. mypy checks that both classes match it.
- Log records from the child process go through a queue and are written by the main process, so only one process rotates the log file.
- A crashed capture process is restarted with the current settings, up to three times in ten minutes. If the web process dies, the capture process notices the closed pipe, writes its pending records, and exits.
- The capture process runs with the same rights as the web process. It isolates crashes and CPU load, not privileges.
- `NETWATCH_CAPTURE_PROCESS=0` keeps everything in one process. The tests use an in-process monitor that is never started.

## Technologies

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
| unittest, coverage | Automated tests and test coverage |
| mypy | Static type checking |
| Ruff | Formatting and lint |
| GitHub Actions | Continuous integration (Python 3.10 and 3.12) |

## Project Structure

```text
```text
Netwatch/
├── .github/
│   ├── dependabot.yml         # Weekly dependency and GitHub Actions updates
│   └── workflows/
│       ├── tests.yml          # CI: format, lint, type check, tests and coverage
│       └── security.yml       # pip-audit on every push and every Monday
│
├── alert_manager.py           # Alert filters and seen status
├── snooze_manager.py          # Alert snooze: which alerts are silenced and until when
├── app.py                     # create_app() and run(): prepares the app, starts capture and the web server
├── live.py                    # Every second: saves records, cleans old ones hourly, sends live updates and notifications
├── routes/                    # Pages and API addresses, all on one Blueprint ("main")
│   ├── common.py              # Blueprint, app services, security headers, cross-site request checks
│   ├── account.py             # Optional password: sign-in, sign-out, requests without sign-in
│   ├── traffic.py             # Dashboard, history, packet search, devices, domains
│   ├── alerts.py              # Alerts, seen status, snoozes
│   ├── settings.py            # Detection settings, retention, notification status and test buttons
│   ├── data.py                # CSV and PCAP exports, cleanup
│   └── health.py              # Health check for monitoring tools
├── notifier.py                # New important alerts to the dashboard and each notification channel
├── channels.py                # Email and phone channels share batching, rate limits, background sending and safe logging
├── mailer.py                  # Email settings, messages and SMTP sending
├── notification_settings.py   # Notification settings saved on the Settings page; the password only goes to NETWATCH_SMTP_HOST
├── summary.py                 # Daily summary: collected from the database, sent by notifier.py
├── push.py                    # Phone notifications: ntfy, Discord, Slack or JSON webhooks
├── auth.py                    # Optional password: comparison, sign-in limits, safe redirects
├── baseline.py                # Learns each device's usual traffic (unusual traffic alerts)
├── capture_process.py         # Runs packet capture in its own process
├── config.py                  # All settings, read from NETWATCH_* variables
├── database.py                # SQLite connection, history, cleanup
├── migrations.py              # Versioned schema upgrades with backups
├── detector.py                # ThreatDetector: passes each packet to the matching rules
├── detection/                 # The rules, combined by ThreatDetector
│   ├── base.py                # Limits, state, settings, trusted devices, creating alerts
│   ├── scans.py               # Port scans, network sweeps and their slow forms
│   ├── volume.py              # SYN and ICMP floods, high DNS traffic, unusual traffic
│   ├── arp.py                 # ARP and IPv6 (NDP) spoofing, ARP requests as sweep probes
│   └── helpers.py             # Alert texts, local address check
├── trusted_devices.py         # Reads and writes the trusted device list and its rule groups
├── device_identity.py         # Device names, manufacturers, private MACs
├── device_manager.py          # Local device tracking
├── domain_extractor.py        # Domain names from DNS, TLS SNI, and HTTP
├── domain_manager.py          # Domain visit storage and queries
├── export_manager.py          # CSV and PCAP export
├── logger.py                  # Rotating log configuration
├── packet_search.py           # Packet search filters
├── settings_manager.py        # Settings page: validation, storage, defaults
├── sniffer.py                 # NetworkMonitor: captures packets and passes them to the detector
├── capture/                   # The parts of NetworkMonitor
│   ├── state.py               # Limits, counters and records waiting to be saved
│   ├── records.py             # Saves waiting records to the database in batches
│   ├── status.py              # Health status and the live dashboard summary
│   └── packets.py             # ICMP type and packet time helpers
├── pyproject.toml             # Version, dependencies, Ruff, mypy and coverage settings
├── requirements.txt           # Exact versions to install
├── requirements-dev.txt       # Development tools (Ruff, mypy, coverage, pip-audit)
├── start.ps1                  # One-command setup and start on Windows; -Install starts it at sign-in
├── start.cmd                  # Runs start.ps1; can be double-clicked
├── start.sh                   # One-command setup and start on Linux and macOS
├── CHANGELOG.md
├── README.md
│
├── docs/                      # Detailed documentation
│
├── evaluation/
│   ├── scenarios.py           # Labeled attack and normal-traffic scenarios
│   ├── evaluate.py            # Replays scenarios or a PCAP, writes the report
│   ├── benchmark.py           # Measures packet processing, database writes and page queries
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
    ├── test_packet_search.py
    ├── fixtures/schemas/      # Database schemas of earlier versions
    ├── test_release.py
    ├── test_settings.py
    └── test_sniffer.py
```
```

The virtual environment, SQLite database and its backups, logs, cache files, and generated PCAP files are excluded from Git.
