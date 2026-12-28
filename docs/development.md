# Development

[← Back to the README](../README.md) · [All documentation](README.md)

## Setup

```bash
pip install -r requirements-dev.txt
```

`requirements-dev.txt` installs NetWatch's dependencies and the development tools (Ruff, mypy, coverage, pip-audit) at the exact versions CI uses. Dependabot keeps them up to date.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Expected result:

```text
Ran 313 tests

OK
```

The page scripts in `static/js` have their own tests, run with Node.js's built-in test runner. No npm packages are needed: [`tests/js/fake_dom.js`](../tests/js/fake_dom.js) is a small fake DOM, and each test runs `common.js` and a page script in a fresh `node:vm` context.

```bash
node --test tests/js/*.test.js     # 18 tests, Node.js 18 or newer
```

They check number and size formatting, that table cells show values as text (never as HTML), the alert badge in the menu, that changes are sent as JSON, which settings count as changed, search parameters, chart labels, the usual-traffic text on the Devices page, that table cells break only between words, and that every page script loads without errors.

Every test uses its own temporary folder, so the tests never touch `data/netwatch.db` or `logs/`. This is enforced in three ways:

- The database has no default location: opening it before `configure_database()` (or `create_app()`) raises an error instead of silently using the real file.
- A test imports every module in a fresh Python process and checks that no database, log file, or global monitor is created.
- On GitHub Actions the build fails if a `data/` or `logs/` folder exists after the tests.

## Code Checks

The same checks run on GitHub Actions for every push and pull request:

```bash
ruff format --check .     # formatting
ruff check .              # common errors and import order
mypy                      # type check
pip-audit -r requirements.txt --strict   # known vulnerabilities in dependencies
```

### Type Hints

Every function in the application and the evaluation tools has parameter and return types, and mypy checks them (`disallow_untyped_defs`). The settings are in `pyproject.toml`. A few notes:

- Scapy and Flask-SocketIO publish no complete type information, so packets are typed as `Any`.
- Scapy classes are imported from their own modules (for example `scapy.layers.inet`), which mypy can follow; `import scapy.all` is still done once so that every protocol layer is loaded for packet parsing.
- mypy checks the code as it runs on Linux (`platform = "linux"`), so results on Windows and in CI are the same.
- `capture_process.Monitor` describes what the web application expects from packet capture. Both `NetworkMonitor` and `CaptureProcess` must match it.

### Test Coverage

```bash
coverage run -m unittest discover -s tests
coverage combine
coverage report
```

Coverage includes the code that runs in the capture child process (`concurrency = ["thread", "multiprocessing"]`), which is why `coverage combine` is needed. CI fails if total coverage drops below 85 %; it is about 90 % now. `coverage html` writes a browsable report to `htmlcov/`.

<details>
<summary><b>What the tests cover</b></summary>

| Area | Covered Behavior |
|---|---|
| Web application | Pages, JSON API endpoints, security headers, Host header validation, CSRF protection of the cleanup, alert, and settings endpoints, templates without inline scripts |
| Database | Packet search, CSV export, device tracking, retention cleanup, database compaction and size, device packet counters, filling empty history minutes |
| Database upgrades | New databases get the latest version, every earlier schema upgrades with its data to the same schema as a new database, backups, rollback of a failed step, refusing newer databases, the unseen-alerts index |
| Unusual traffic | Learning the usual amount per active minute, no alerts while learning, unanswered bursts reported once per episode and again after a quiet minute, answered downloads and uploads not reported, one spike not ruining the profile, replayed packets, profile limit, saving and loading profiles, cleanup of old profiles, live capture loading and saving them, thresholds from the settings |
| Notification settings | Values are checked per field and nothing is saved on an error, addresses cannot add email headers, saved settings replace the environment and apply without a restart, the password is only sent to `NETWATCH_SMTP_HOST` and never shown, only NetWatch pages can change them, reset returns to the environment, saved settings survive a restart |
| Notification channels | A new channel only builds and sends: the first alert goes at once and later ones are batched by the channel's interval, failures are logged with the server only, the test message is limited and explains failures; a misconfigured only channel turns the daily summary off |
| Daily summary | Time parsing, the last 24 hours only, local devices only for the busiest list, quiet days, long lists shortened, sent once a day at the set time or later that day, never twice after a restart, a failure is not retried every second and is logged without the password, Send Summary Now with errors explained and limited to the NetWatch page |
| Alert snooze | Invalid requests refused, scopes match the right alerts, expiry, same scope replaced, limit of 100, matching alerts marked as seen, snoozed alerts kept but not reported, requests only from the NetWatch page |
| Phone notifications | Service detection, https required except on the local network, ntfy title and priority, no @everyone or <!channel> from device names, errors explained without the address, real HTTP request to a local test server, redirects not followed, first alert at once then batched, test button limited to the NetWatch page |
| Notifications | Only alerts after start and of the chosen severity, email settings from the environment, no password without encryption, password not in logs or `repr`, STARTTLS and SSL connections, one email per minute with alerts in between combined, long lists shortened, failures logged, alerts sent to the dashboard, desktop notifications only after the browser allows them, test email from the Settings page (rate limit, clear errors without the password, only from the NetWatch page) |
| Password | Pages redirect and the API answers 401 without sign-in, health check and static files stay open, sign-in and sign-out, wrong passwords and the one-minute lock, sign-in from other sites and with `Origin: null` rejected, `HttpOnly` and `SameSite=Strict` cookie, live updates refused before sign-in, everything open without a password |
| Benchmark | The performance script runs on a small database and reports every measurement; generated packets are in capture order |
| Threat detection | TCP and UDP port scans (without false alarms from DNS replies or many servers), slow port scans and slow sweeps (one alert per 30 ports or addresses, answered devices not counted, fast scans not reported twice, state cleaned up), network sweeps with ARP, ICMP, TCP and UDP probes (not replies, internet or broadcast addresses, or ARP probes), SYN floods from one or spoofed sources, ICMP floods without counting replies, DNS traffic, ARP spoofing, IPv6 neighbor spoofing (not for the same MAC, no override flag, packets from another network, or a change after 5 minutes), trusted devices (all rules or only some: a Pi-hole trusted for DNS is still reported for scans), parsing and writing back trusted device rules, thresholds from environment variables, memory cleanup |
| Detection accuracy | Every evaluation scenario has its expected result, attacks raise only the expected alert, saved PCAPs replay with the same alerts; all normal traffic at once raises no alarm, and a fast attack and the known miss behave as published inside it |
| Packet search | Port, protocol, IP and time filters, whole-minute time ranges, invalid values ignored, values passed as SQL parameters |
| Packet capture | Sample mode, batch database writes, capture failure detection, malformed packets, IPv6 and ICMPv6 processing, ICMP replies and errors, detection by capture time, ARP alerts, collecting domains and device names |
| Domain visibility | Domain validation, TLS SNI parsing, split ClientHello reassembly, HTTP Host header, DNS queries, aggregation, filters, cleanup, domain CSV export (one row per device and domain, time range, formula-safe device names) |
| Alerts | Time, severity, type, status, and text filters, marking alerts as seen, migration of older databases |
| Capture process | Capture runs in a separate process, settings reach it, its log lines reach the main log, a crashed process is restarted with its settings, stopping ends it; the health check for live, sample, stopped capture and an unreadable database |
| Isolation | No files opened on import, no default database, separate detector per app, configuration from environment variables |
| Start scripts | `start.ps1` is saved so Windows PowerShell 5.1 reads it correctly, has no syntax errors, and `start.cmd` is plain ASCII; `start.sh` has Unix line endings, no syntax errors, and rejects unknown options and invalid ports. CI jobs on Windows and Ubuntu set up a clean checkout with the script, check that a second run reuses the environment, and start NetWatch. `-Install` adds a minimized sign-in shortcut with the right port and `-Uninstall` removes it (in a temporary folder, not the real Startup folder); conflicting options are refused |
| Release | The version is the same in the code, `pyproject.toml`, and the changelog; pinned requirements match the project dependencies; CI installs tools from the requirements files |
| Live loop and cleanup | Cleanup deletes only records older than the retention period, 0 turns it off, the period saved on the Settings page is used, it runs at start and then hourly, one failed turn does not stop live updates, new alerts reach the dashboard |
| Settings | Saving, range validation, applying to the running detector, keeping values after restart, reset to environment or defaults, trusted device validation and storage |
| Hardening | CSV formula injection, PCAP export without files in the project folder, batch device writes outside the capture thread, pending record limit |
| New devices | Recognized by MAC address (an IP change is not new, a new MAC on an old IP is), quiet for the first 30 minutes, IPv4 and IPv6 of one device reported once, private MAC addresses with Low severity, name from the same batch, no alert if the device could not be saved, can be turned off |
| Device identification | Manufacturer lookup, private MAC detection, DHCP and mDNS hostnames, device names on the Devices page, this computer, local IPv6 addresses joined to the device with the same MAC address |

</details>

## Performance

```bash
python -m evaluation.benchmark
```

Measures packet processing, database writes and page queries with a million stored packets in a temporary folder. See [Performance](performance.md) for the latest numbers and what they changed.

## Detection Accuracy

```bash
python -m evaluation.evaluate --output evaluation/RESULTS.md
```

Run this after changing a detection rule and commit the new `RESULTS.md` together with the change. `tests/test_evaluation.py` fails if a scenario's result changes unexpectedly. See [`evaluation/README.md`](../evaluation/README.md).

## Releasing a Version

NetWatch follows [Semantic Versioning](https://semver.org/).

1. Set the new version in `config.py` (`__version__`) and `pyproject.toml`.
2. In `CHANGELOG.md`, move the entries under **Unreleased** to a new section with the version and date, and update the comparison links at the bottom.
3. Commit as `Release X.Y.Z` and push. `tests/test_release.py` checks that the three places agree.
4. When CI is green, tag the commit and push the tag:

```bash
git tag -a vX.Y.Z -m "NetWatch X.Y.Z"
git push origin vX.Y.Z
```
