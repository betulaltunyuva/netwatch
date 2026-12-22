# Configuration and Health Check

[← Back to the README](../README.md) · [All documentation](README.md)

## Environment Variables

NetWatch is configured with environment variables:

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_INTERFACE` | Scapy default | Network interface to capture from, e.g. `Wi-Fi`, `Ethernet`, `eth0` |
| `NETWATCH_PORT` | `5000` | Port of the local web dashboard |
| `NETWATCH_RETENTION_DAYS` | `30` | Records older than this are deleted automatically every hour (`0` disables it, max `365`) |
| `NETWATCH_DATA_DIR` | `data/` | Folder where the SQLite database is stored |
| `NETWATCH_LOG_DIR` | `logs/` | Folder where the rotating log file is written |
| `NETWATCH_PASSWORD` | Not set | If set, pages, the API and live updates ask for this password first (see [Password](#password)) |
| `NETWATCH_SECRET_KEY` | Random per run | Fixed Flask secret key; with a password, set it to stay signed in after a restart |
| `NETWATCH_DEBUG` | `0` | Set to `1` to enable Flask debug mode |
| `NETWATCH_CAPTURE_PROCESS` | `1` | Set to `0` to capture packets inside the web server process instead of a separate process |
| `NETWATCH_<SETTING>` | See [Custom Thresholds](detection.md#custom-thresholds) | Detection thresholds |

Example for Windows PowerShell:

```powershell
$env:NETWATCH_INTERFACE = "Wi-Fi"
$env:NETWATCH_PORT = "8080"
python app.py
```

## Password

NetWatch listens only on `127.0.0.1`, so other computers cannot open it. On a computer that other people also use, set a password:

```powershell
$env:NETWATCH_PASSWORD = "choose-a-long-password"
python app.py
```

- Every page asks for the password first; the API answers `401` and live updates are refused until you sign in. **Sign Out** appears in the menu.
- After five wrong passwords, sign-in is locked for a minute.
- The session cookie cannot be read by JavaScript (`HttpOnly`) and is not sent with requests from other sites (`SameSite=Strict`). The sign-in form accepts posts only from the NetWatch page itself.
- `/api/health` stays open, because monitoring scripts use it and it contains no traffic data.
- Sessions end when NetWatch restarts, unless `NETWATCH_SECRET_KEY` is set to a fixed value.

The password is meant for a shared computer, not for opening NetWatch to a network: the dashboard has no HTTPS. To look at it from another computer, use an SSH tunnel (`ssh -L 5000:127.0.0.1:5000 user@netwatch-host`).

Available interface names can be listed with:

```bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

## Health Check

`http://127.0.0.1:5000/api/health` reports whether NetWatch is working. It returns HTTP `200` when everything is fine (`"status": "ok"`) or usable with warnings (`"degraded"`, for example sample data instead of live capture), and HTTP `503` with `"status": "error"` when packet capture is not running or the database cannot be read.

```json
{
  "status": "ok",
  "version": "1.4.0",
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

The `capture` section also reports skipped packets, pending and dropped database records, and the last capture, detector, device, and database errors. Warnings (status `degraded`) include sample data mode, write errors, dropped records, and capture process restarts.

## Windows Packet Capture

Live network capture may require:

- Running VS Code or the terminal as Administrator
- Installing a compatible packet capture driver such as [Npcap](https://npcap.com/)
- Allowing Python through the Windows firewall when requested

If packet capture cannot start (for example, Npcap is missing or permissions are insufficient), NetWatch detects the failure within one second and switches to sample data mode. If capture stops later while the application is running, the dashboard shows the error and the data mode changes to **Unavailable**.
