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
| `NETWATCH_NEW_DEVICE_ALERTS` | `1` | Set to `0` to turn off alerts for devices joining the network for the first time |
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

## Notifications

New alerts of the chosen severity (default: **Critical**, `NETWATCH_NOTIFY_SEVERITY` = `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`) can be reported in two ways. Alerts that existed before NetWatch started are not reported.

### Desktop notifications

Click **Turn On Desktop Notifications** in the Alerts box of the Live Dashboard and allow notifications in the browser. New alerts then appear as notifications of the operating system (Windows, macOS, Linux) while the dashboard tab is open, even in the background. At most three are shown at once.

### Email

Email is off unless a server and a recipient are set:

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_SMTP_HOST` | not set | SMTP server, e.g. `smtp.gmail.com` |
| `NETWATCH_EMAIL_TO` | not set | Recipient address; several can be separated with commas |
| `NETWATCH_SMTP_USER` | not set | User name for the server, usually the email address |
| `NETWATCH_SMTP_PASSWORD` | not set | Password; for Gmail or Outlook use an *app password*, not the account password |
| `NETWATCH_SMTP_SECURITY` | `starttls` | `starttls` (port 587), `ssl` (port 465) or `none` (port 25, only without a password) |
| `NETWATCH_SMTP_PORT` | by security | Server port |
| `NETWATCH_EMAIL_FROM` | user name | Sender address |

```powershell
$env:NETWATCH_SMTP_HOST = "smtp.gmail.com"
$env:NETWATCH_SMTP_USER = "you@gmail.com"
$env:NETWATCH_SMTP_PASSWORD = "your-app-password"
$env:NETWATCH_EMAIL_TO = "you@gmail.com"
python app.py
```

- **Check the settings** on the Settings page: the Notifications box shows the server and recipients (never the password), and **Send Test Email** sends a test right away. If it fails, the reason is shown, for example a rejected password (Gmail and Outlook need an app password), a wrong port for the security mode, or an unreachable server.
- **At most one email per minute.** Alerts that arrive in between are sent together in the next email (up to 50 are listed), so an attack does not fill the mailbox.
- The connection is encrypted and the server certificate is checked. A password is never sent over an unencrypted connection: with `none` and a password, email stays off and the log says why.
- Emails are sent in the background; a slow or unreachable server does not delay the dashboard. Failures are written to the log without the password or the server's full reply.
- **Privacy:** email is the only feature that sends data off the computer. The email contains the alert type, time, message and IP addresses, and is handled by your email provider.

## Health Check

`http://127.0.0.1:5000/api/health` reports whether NetWatch is working. It returns HTTP `200` when everything is fine (`"status": "ok"`) or usable with warnings (`"degraded"`, for example sample data instead of live capture), and HTTP `503` with `"status": "error"` when packet capture is not running or the database cannot be read.

```json
{
  "status": "ok",
  "version": "1.8.0",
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

## Linux and macOS Packet Capture

Live capture needs root rights on Linux and macOS. `./start.sh --sudo` sets everything up as your user and starts only NetWatch itself with `sudo -E`, so NETWATCH_* variables keep working. Without it, NetWatch starts with sample data.

## Windows Packet Capture

Live network capture may require:

- Running VS Code or the terminal as Administrator, or starting with `.\start.cmd -Elevate`
- Installing a compatible packet capture driver such as [Npcap](https://npcap.com/)
- Allowing Python through the Windows firewall when requested

`start.cmd` and `start.ps1` say before starting if Npcap is missing or the window has no administrator rights. With `-Elevate`, Windows asks for permission and NetWatch starts in a new window. NETWATCH_* variables set only in the current window do not reach that window, so set them for your user account instead (System Properties → Environment Variables); the script lists any it would leave behind, by name only.

If packet capture cannot start (for example, Npcap is missing or permissions are insufficient), NetWatch detects the failure within one second and switches to sample data mode. If capture stops later while the application is running, the dashboard shows the error and the data mode changes to **Unavailable**.
