# Changelog

All notable changes to NetWatch are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.12.0] - 2026-12-28

### Added

- **IPv6 neighbor (NDP) spoofing detection**: NetWatch now warns when an IPv6
  address, such as the router's, is announced with a different MAC address
  within 5 minutes. Before, this was only checked for IPv4 (ARP). The
  evaluation has two new scenarios for it.

### Fixed

- A router answering many IPv6 devices was reported for a network sweep,
  because its answers were counted as probes.
- The notification form on the Settings page showed the wrong port and
  security and left out the user name when `NETWATCH_SMTP_HOST` was set
  without `NETWATCH_EMAIL_TO`. Saving it would have stored the wrong values.
- Automatic cleanup now runs as soon as NetWatch starts. Before, the first one
  could wait until the computer had been on for an hour, so on a computer used
  for less than that at a time old records were never deleted. Records older
  than the retention period (30 days by default) are therefore deleted at the
  first start; to keep them, raise the period on the Settings page before
  updating.

## [1.11.0] - 2026-12-27

### Added

- **Evaluation with all traffic at once**: the detection results now also
  replay every normal scenario on one timeline (18,711 packets over 66
  minutes) and each attack inside it. There are no false alarms, and 13 of 14
  attacks are caught as fast as alone. The very slow host discovery is missed
  when most addresses it probes are live devices that answer; this is listed
  as a known miss with the setting that changes it. `--skip-mixed` leaves out
  this slower run.

- **Notification settings on the Settings page**: the alerts to report, the
  email server, port, security, user name, sender, recipients and the daily
  summary time can be changed and saved without a restart. Saved settings take
  the place of the matching environment variables; **Use Environment
  Variables** returns to them. Secrets stay out of the page and the database:
  the email password is read from `NETWATCH_SMTP_PASSWORD` and only sent to the
  server in `NETWATCH_SMTP_HOST`, and phone notifications are still set with
  `NETWATCH_PUSH_URL`.

### Changed

- **Notification channels share one design** (`channels.py`): email and phone
  notifications now use the same code for batching, rate limits, background
  sending, the test buttons and logging without passwords or secret addresses.
  Email code moved to `mailer.py`. A new channel only builds and sends its
  message. Behavior is unchanged.
- **The web app is split by area**: `app.py` keeps only `create_app()` and
  `run()`; pages and API addresses moved to the `routes/` package (traffic,
  alerts, settings, data, health, sign-in) and the live update loop to
  `live.py`. Addresses and behavior are unchanged.
- **Detection rules are split by kind**: `detector.py` keeps
  `ThreatDetector.analyze_packet()`; the rules moved to the `detection/`
  package (scans, floods and unusual traffic, ARP) and the trusted device list
  to `trusted_devices.py`. The evaluation report is identical before and after.
- **Packet capture is split too**: `sniffer.py` captures and analyzes packets;
  saving records in batches and the health and dashboard summaries moved to the
  `capture/` package.

### Fixed

- With a misconfigured email server as the only channel, the daily summary
  showed as on although it had nowhere to go. It is now off, and the Settings
  page says why.

### Documentation

- Limitations explain why the dashboard uses the development web server and
  how to measure false alarms on your own network with `--replay`.

## [1.10.0] - 2026-12-26

### Added

- **Daily summary**: with `NETWATCH_SUMMARY_TIME` (for example `08:00`),
  NetWatch sends a summary of the last 24 hours by email, phone notification
  or both: alerts by severity, the most common alert types, active and new
  devices, and the devices that sent the most packets. It is sent once a day,
  also when NetWatch starts later that day, and never twice after a restart.
  The Settings page shows the setting and has a **Send Summary Now** button.

- **Start automatically at sign-in on Windows**: `.\start.cmd -Install` adds a
  shortcut to the Startup folder, so NetWatch starts in a minimized window
  whenever you sign in, without administrator rights; `-Uninstall` removes it.
  It lists, by name only, NETWATCH_* settings that are set only in the current
  window and would not be used at sign-in, and refuses `-Elevate`, which would
  ask for administrator rights at every sign-in.

- **Alert snooze**: a **Snooze** button next to every alert silences that alert
  type from that device, every alert from the device, or the alert type from
  every device, for 1 hour, 8 hours, 1 day or 7 days. Snoozed alerts are still
  recorded and listed, but they are saved as seen and send no desktop, email
  or phone notification. Active snoozes are listed on the Alerts page and can
  be ended early. The database is upgraded to schema version 4 (a backup is
  made first).

## [1.9.0] - 2026-12-25

### Added

- **Phone notifications** through ntfy, Discord, Slack or any address that
  accepts JSON (`NETWATCH_PUSH_URL`). The first alert is sent at once, later
  ones together at most every 30 seconds. ntfy gets the alert's urgency as its
  priority. The Settings page shows the service and server (never the full
  address, which works like a password) and has a **Send Test Notification**
  button that explains failures, such as a deleted webhook or a refused token.
  `https://` is required except for a server on the local network, redirects
  are not followed, and device names cannot mention everyone on Discord or
  Slack. No new package is needed.

## [1.8.0] - 2026-12-25

### Added

- **Slow scan detection**: scans too slow for the port scan and network sweep
  rules are now caught by two slower checks with Medium severity: 30
  different TCP ports on one device within 15 minutes, and 30 local addresses
  that did not answer, probed within 10 minutes. Counting only unanswered
  addresses keeps a router that refreshes its devices with ARP from looking
  like a sweep. A scan that keeps going raises one alert per 30 ports or
  addresses. The four limits are on the Settings page. The evaluation now
  detects 14 of 14 attacks (was 12), with the same single false alarm.
- **New device alerts** (`NEW_DEVICE`): NetWatch reports a device that joins
  the network with a MAC address it has never seen, with its manufacturer
  and, if it announced one, its name. Devices are recognized by MAC address,
  so an IP address change is not reported, but another device taking an old
  IP address is. The rule waits until the device list has existed for 30
  minutes, so the first run does not report every device. Private MAC
  addresses are reported with Low severity, others with Medium.
  `NETWATCH_NEW_DEVICE_ALERTS=0` turns it off.

## [1.7.0] - 2026-12-25

### Added

- **`start.sh` for Linux and macOS**, the counterpart of `start.ps1`: it sets
  up the virtual environment, installs the packages only when
  `requirements.txt` changes, stops if the port is taken, starts NetWatch and
  opens the dashboard. `--sudo` starts NetWatch with root rights for live
  capture and keeps the NETWATCH_* variables; `--port`, `--no-browser` and
  `--check` work as on Windows. A new Ubuntu CI job runs it on a clean
  machine. Both scripts share the same record of installed packages.

### Changed

- README screenshots of the Live Dashboard, Settings and Data Export pages
  show the desktop notification button, the Notifications box, trusted
  devices limited to some rules and the domain activity CSV. They use made-up
  demo data.

## [1.6.0] - 2026-12-24

### Added

- **One-command start on Windows**: `.\start.cmd` (or double-click it) runs
  `start.ps1`, which creates the virtual environment on the first run,
  installs the packages again only when `requirements.txt` changes, says if
  Npcap is missing or administrator rights may be needed, stops with a clear
  message if the port is taken, starts NetWatch and opens the dashboard.
  Options: `-Elevate` (administrator window), `-Port`, `-NoBrowser` and
  `-Check` (set up only). A new Windows CI job runs the script on a clean
  machine.
- **Trusted devices per rule**: on the Settings page, a trusted device can
  be followed by the rules it may break, for example `192.168.1.2 dns` for a
  Pi-hole. It is then exempt from the high DNS traffic rule only, and a scan
  or flood from it is still reported. Rule names: `dns`, `scan`, `sweep`,
  `flood`, `traffic`. An address without rule names is trusted for all of
  them, so saved settings keep their meaning. The evaluation's Pi-hole is now
  trusted for `dns` only and still raises no alarm.
- **Send Test Email** on the Settings page: the Notifications box shows the
  email settings (without the password) and sends a test email right away.
  If sending fails, the page explains why, for example a rejected password,
  a port that does not match the security mode, or an unreachable server.

## [1.5.0] - 2026-12-23

### Added

- **Unusual traffic detection** (`TRAFFIC_ANOMALY`), the first rule that
  learns: each local device's packets per active minute are learned for 60
  active minutes. After that, a minute with 5 times the usual amount, at
  least 1,000 packets and fewer than a quarter of them answered raises an
  alert. The reply condition keeps downloads and backups quiet. Learned
  profiles are stored (database schema version 3) and survive a restart; the
  Devices page shows each device's usual traffic. Three thresholds on the
  Settings page.
- Three evaluation scenarios with an hour of learning first: a camera joining
  a botnet (detected in 20 seconds), a game download and a cloud backup (no
  alerts). 12 / 14 attacks detected, 1 / 12 normal scenarios with an alarm.
- **Optional password** (`NETWATCH_PASSWORD`): sign-in page, Sign Out in the
  menu, API answers `401` and live updates are refused until signed in, five
  wrong passwords lock sign-in for a minute.
- **JavaScript tests** for the page scripts with Node's built-in test runner
  and a small fake DOM (no npm packages), run in CI.
- **Notifications for critical alerts** (or any chosen severity with
  `NETWATCH_NOTIFY_SEVERITY`): desktop notifications from the Live Dashboard
  after the browser allows them, and optional email over SMTP
  (`NETWATCH_SMTP_HOST`, `NETWATCH_EMAIL_TO`, ...). At most one email per
  minute; alerts in between are sent together. A password is never sent
  without encryption. Email is off by default.
- **IPv6 device discovery**: devices with local IPv6 addresses (`fe80::`,
  `fd00::`) appear on the Devices page. When the MAC address matches an IPv4
  device, the IPv6 addresses are listed under it and its domains and
  last-seen time are combined, so a device appears only once. Temporary
  global IPv6 addresses are not counted.
- **Domain activity CSV** on the Data Export page: one row per device and
  domain for the last hour, day, week or month, with sources, hits and first
  and last seen.
- **Performance benchmark** (`python -m evaluation.benchmark`): packet
  processing, database writes and page queries with a million stored packets.
  Results in `docs/performance.md`.

### Changed

- Packet processing is about 2.5 times faster: raw bytes are kept for PCAP
  export instead of a full copy of every Scapy packet.
- Packets are written in batches of up to 1,000 instead of 100, about 5 times
  faster: opening and closing the database for every small batch was the
  bottleneck.
- `Referrer-Policy` is `same-origin` instead of `no-referrer`. With
  `no-referrer` browsers send `Origin: null` for the app's own HTML forms, and
  the sign-in form was rejected. Other sites still receive no referrer.
- The menu stays on one line down to about 1,000 px wide and becomes an even
  4 + 4 grid on tablets, instead of leaving one or two buttons alone on a
  second line.
- The Settings screenshot in the README shows the network sweep thresholds
  and a trusted device.
- The Devices table keeps words whole: dates show the day above the time,
  and status, IP and MAC addresses stay on one line. The Devices screenshot
  shows the new Usual Traffic column.

### Fixed

- CSV downloads send `Content-Type: text/csv; charset=utf-8` once instead of
  repeating the charset.

## [1.4.0] - 2026-12-20

### Added

- **Network sweep detection** (`NETWORK_SWEEP`): one source probing 20
  different local devices within 15 seconds with ARP requests, pings, TCP SYN
  or UDP to service ports, as `nmap -sn`, `fping` or an SMB worm does. Replies
  and internet addresses are not counted. Both thresholds can be changed on
  the Settings page.
- ARP requests are now analyzed (before, only ARP replies were checked).
- Six new evaluation scenarios: three sweeps that are detected, a very slow
  sweep that is a known miss, and two normal scenarios (a router refreshing
  35 devices, a smart home hub polling 15 devices) that stay quiet.

### Changed

- ICMP floods are counted per target device, so a ping sweep is reported as a
  sweep, not as a flood.

## [1.3.0] - 2026-12-20

### Added

- Type hints on every function, checked with mypy in CI
  (`disallow_untyped_defs`). `capture_process.Monitor` describes what the web
  application expects from packet capture; both monitors are checked
  against it.
- Test coverage is measured in CI, including the capture child process, and
  the build fails below 85 % (about 90 % now).
- Tests for packet search filters and the PCAP export.
- `docs/` folder with the detailed documentation; the README is shorter and
  links to it.

### Changed

- The PCAP export writes its temporary file to the system's temporary folder
  instead of creating an `exports/` folder in the project.
- Scapy classes are imported from their own modules so that mypy can check
  them.

## [1.2.0] - 2026-12-20

### Added

- `/api/health` reports packet capture, the capture process and the
  database, with HTTP 503 when NetWatch is not working.

### Changed

- Packet capture, detection and database writes run in their own process
  (`capture_process.py`), so serving pages does not compete with capture,
  and a crash in capture does not stop the web server. A crashed capture
  process is restarted with the current settings, up to three times in ten
  minutes. `NETWATCH_CAPTURE_PROCESS=0` keeps everything in one process.
- Log lines from the capture process are written to the same log file by the
  main process.

## [1.1.0] - 2026-12-20

### Added

- **Versioned database upgrades** (`migrations.py`). The schema version is
  stored in the database file; upgrades run step by step, each in one
  transaction, after a backup to `data/backups/`. Databases from before
  versioning are recognized, and a database from a newer NetWatch is refused
  with a clear message.
- An index for unseen alerts, used by the alert count shown on every page.

### Changed

- Updated scapy to 2.8.0, Flask-SocketIO to 5.7.3 and Ruff to 0.17.7, and
  the GitHub Actions `checkout` and `setup-python` to v7 (Dependabot).

## [1.0.0] - 2026-12-20

First versioned release. It collects the work below into one release and adds
the release tooling.

### Added

- **Detection evaluation** (`evaluation/`): 18 labeled attack and
  normal-traffic scenarios replayed through the live packet pipeline, with a
  generated [results report](evaluation/RESULTS.md), PCAP export of the
  scenarios, and `--replay` to run any capture through the rules.
- **Trusted devices** on the Settings page: traffic volume and scan rules do
  not alert on listed IPs; ARP spoofing is still checked for them.
- Detection of SYN floods whose packets come from many (spoofed) addresses.
- **Settings page** for detection thresholds and the retention period, applied
  without a restart.
- **UDP port scan** detection.
- **Alerts page** with filters and seen status; the menu shows unseen alerts.
- **Domain visibility** from DNS, TLS SNI and HTTP Host headers, and **device
  identification** from DHCP, mDNS and the MAC manufacturer.
- Database compaction (`VACUUM`) after cleanup and the database size on the
  Data Export page.
- `pyproject.toml` with the version, dependencies and tool settings,
  this changelog, Dependabot updates for Python packages and GitHub Actions,
  and a `pip-audit` check for known vulnerabilities in CI and every week.
- `NETWATCH_LOG_DIR` to choose the log folder.
- The version is printed and logged when NetWatch starts.

### Changed

- The app is built by `create_app(config)`. Importing a module no longer opens
  the database, creates the log file, or starts a global monitor.
- All `NETWATCH_*` variables are read in one place (`config.py`).
- Port scans are counted per target device and SYN floods per target service,
  so a torrent client is not a scan and a scan is not also a flood.
- ICMP replies and error messages are not counted as a flood, so the victim of
  a ping flood is not reported as an attacker.
- Detection uses each packet's capture time instead of its processing time.
- Page scripts moved to static files; the Content-Security-Policy no longer
  allows inline scripts or styles.
- Code is formatted and linted with Ruff in CI. Its settings moved from
  `ruff.toml` to `pyproject.toml`.

### Fixed

- A test wrote to the real database; tests now always use temporary folders,
  and CI fails if `data/` or `logs/` appear after the tests.

### Security

- Text in CSV exports that starts with `=`, `+`, `-` or `@` is escaped.
- Pending records are capped when the database cannot be written.
- SQLite connections are closed at the end of each block.

## Before 1.0.0

Development before versioning, by date:

- **2026-10-31** — MIT license.
- **2026-10-14** — IPv6, ICMPv6 and ARP capture; ARP spoofing detection;
  interface selection; fallback to sample mode when capture fails; thresholds
  from environment variables; automatic retention cleanup; Host header
  validation, CSRF protection and a Content-Security-Policy.
- **2026-09-13** — SQLite storage, traffic history, packet search, device
  tracking, CSV and PCAP export, offline Chart.js and Socket.IO, rotating
  logs, and the first automated tests.
- **2026-03-27** — First version: live packet capture with Scapy and a
  real-time dashboard.

[Unreleased]: https://github.com/betulaltunyuva/Netwatch/compare/v1.12.0...HEAD
[1.12.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/betulaltunyuva/Netwatch/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/betulaltunyuva/Netwatch/releases/tag/v1.0.0
