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

New alerts of the chosen severity (default: **Critical**, `NETWATCH_NOTIFY_SEVERITY` = `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`) can be reported in three ways. Alerts that existed before NetWatch started are not reported.

### Settings page or environment variables

The **Notifications** box on the Settings page sets the alerts to report, the email server, port, security, user name, sender, recipients and the daily summary time. **Save Notifications** applies them at once, without a restart, and they are kept in the database. Saved settings take the place of `NETWATCH_NOTIFY_SEVERITY`, `NETWATCH_SMTP_HOST`, `NETWATCH_SMTP_PORT`, `NETWATCH_SMTP_SECURITY`, `NETWATCH_SMTP_USER`, `NETWATCH_EMAIL_FROM`, `NETWATCH_EMAIL_TO` and `NETWATCH_SUMMARY_TIME`; **Use Environment Variables** deletes them and the variables count again. Wrong values are shown next to their field and nothing is saved.

**Secrets are never entered on the page or saved in the database:**

- The email password stays in `NETWATCH_SMTP_PASSWORD`, and it is **only sent to the server in `NETWATCH_SMTP_HOST`**. If the page names another server, NetWatch connects without the password and the page says why, so changing the server on the page cannot send the password somewhere else. To sign in to a new server, change both variables and restart NetWatch.
- Phone notifications are set up only with `NETWATCH_PUSH_URL`, because the address itself is the secret.

**Snooze** a known false alarm, such as high traffic during a nightly backup, with the **Snooze** button next to an alert on the Alerts page. Choose this alert type from this device, every alert from the device, or this alert type from every device, for 1 hour, 8 hours, 1 day or 7 days. Snoozed alerts are still recorded and listed, but they are saved as seen and send no desktop, email or phone notification. Active snoozes are listed on the Alerts page and can be ended early; snoozing also marks matching unseen alerts as seen.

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

- **Check the settings** on the Settings page: the Notifications box shows the server and recipients (never the password) and can change them, and **Send Test Email** sends a test right away. If it fails, the reason is shown, for example a rejected password (Gmail and Outlook need an app password), a wrong port for the security mode, or an unreachable server.
- **At most one email per minute.** Alerts that arrive in between are sent together in the next email (up to 50 are listed), so an attack does not fill the mailbox.
- The connection is encrypted and the server certificate is checked. A password is never sent over an unencrypted connection: with `none` and a password, email stays off and the log says why.
- Emails are sent in the background; a slow or unreachable server does not delay the dashboard. Failures are written to the log without the password or the server's full reply.
- **Privacy:** email and phone notifications are the only features that send data off the computer. The email contains the alert type, time, message and IP addresses, and is handled by your email provider.

### Phone notifications

NetWatch can send alerts to your phone through [ntfy](https://ntfy.sh/) (free, no account needed), a Discord channel, a Slack channel, or any web address that accepts JSON. No extra package is installed; Python's own HTTP client is used.

**With ntfy:**

1. Install the ntfy app on the phone and subscribe to a topic. Anyone who knows the topic name can read it, so choose a long random name, for example `netwatch-k3y9f2a7c41d`.
2. Set the address and start NetWatch:

```powershell
$env:NETWATCH_PUSH_URL = "https://ntfy.sh/netwatch-k3y9f2a7c41d"
.\start.cmd
```

3. On the Settings page, click **Send Test Notification**. The phone should show it within seconds.

**With Discord or Slack**, create an *incoming webhook* for a channel and use its address as `NETWATCH_PUSH_URL`; the service is recognized from the address.

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_PUSH_URL` | not set | Notification address (ntfy topic, Discord or Slack webhook, or your own server) |
| `NETWATCH_PUSH_FORMAT` | from the address | `ntfy`, `discord`, `slack` or `json`; needed for your own ntfy server (otherwise `json` is used) |
| `NETWATCH_PUSH_TOKEN` | not set | Access token for a protected ntfy topic, sent as `Authorization: Bearer` |

- **The first alert is sent at once**, later ones at most every 30 seconds, together in one notification (up to 10 are listed), so an attack does not make the phone ring constantly.
- ntfy gets the alert's urgency as its priority: Critical alerts use the highest priority, which makes the phone sound even in some quiet modes.
- **The address is treated as a secret**, since Discord and Slack addresses and ntfy topics work like passwords. The Settings page and the log show only the service and server name. `https://` is required, except for a server on your local network such as your own ntfy server.
- **Redirects are not followed**, so the alert text is sent only to the address you set.
- **Device names cannot be used to notify everyone.** Alert messages contain names that devices announce themselves; a device named `@everyone` does not mention anyone on Discord, and Slack's `<!channel>` is shown as text.
- **Privacy:** the notification contains the alert type, message and IP addresses and passes through the service you chose (ntfy.sh, Discord or Slack). Run your own ntfy server to keep it on your network.

### Daily summary

Set a time of day (here or in the **Daily summary time** field on the Settings page), and NetWatch sends a summary of the last 24 hours by email, phone notification or both (whichever is set up above):

```powershell
$env:NETWATCH_SUMMARY_TIME = "08:00"
```

| Variable | Default | Description |
|---|---|---|
| `NETWATCH_SUMMARY_TIME` | not set | Time of day for the summary, `HH:MM` in the computer's time zone, for example `08:00` |

The summary lists the number of alerts by severity, the most common alert types and the devices with the most alerts, how many alerts are not yet marked as seen, active and new devices (with their names), the number of packets and the devices that sent the most. A day without alerts or new devices is reported as *all quiet*.

- **Once a day.** If NetWatch is not running at that time, for example because the computer was off, the summary is sent when it starts later that day. The day is saved in the database, so a restart does not send it twice, and a failed summary is not retried until the next day; the log says why it failed.
- **Send Summary Now** on the Settings page sends it right away to check the setup; it does not replace the day's summary.
- The summary contains the same kind of data as alert notifications (IP addresses and device names) and goes through the same email provider or notification service.
- Without email or phone notifications, or with a time such as `8am`, the summary stays off and the Settings page and the log say why.

## Health Check

`http://127.0.0.1:5000/api/health` reports whether NetWatch is working. It returns HTTP `200` when everything is fine (`"status": "ok"`) or usable with warnings (`"degraded"`, for example sample data instead of live capture), and HTTP `503` with `"status": "error"` when packet capture is not running or the database cannot be read.

```json
{
  "status": "ok",
  "version": "1.12.0",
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

### Start automatically at sign-in

```powershell
.\start.cmd -Install
```

NetWatch then starts in a minimized window whenever you sign in to Windows, without opening the browser; open the dashboard at http://127.0.0.1:5000 (or the `-Port` you gave, for example `.\start.cmd -Install -Port 5050`). Close the window to stop it.

- It adds a `NetWatch.lnk` shortcut to your Startup folder (`shell:startup`), so no administrator rights or scheduled task are needed, and it also appears under **Task Manager → Startup apps**. The environment is set up right away, so nothing is installed at sign-in.
- **Settings:** the window started at sign-in sees only NETWATCH_* variables saved for your user account. `-Install` lists, by name only, any that are set only in the current window and shows the command that saves one, for example `[Environment]::SetEnvironmentVariable('NETWATCH_PUSH_URL', $env:NETWATCH_PUSH_URL, 'User')`.
- **Capture:** `-Install` cannot be combined with `-Elevate`, because Windows would ask for administrator rights at every sign-in. Npcap's default setup lets NetWatch capture without them; if the dashboard shows Sample Data, reinstall Npcap without *Restrict Npcap driver's access to Administrators only*.
- `.\start.cmd -Uninstall` removes the shortcut. A NetWatch that is already running keeps running until its window is closed.

If packet capture cannot start (for example, Npcap is missing or permissions are insufficient), NetWatch detects the failure within one second and switches to sample data mode. If capture stops later while the application is running, the dashboard shows the error and the data mode changes to **Unavailable**.
