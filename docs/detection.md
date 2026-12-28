# Detection Rules

[← Back to the README](../README.md) · [All documentation](README.md)

NetWatch uses lightweight rule-based threat detection, plus one rule that learns each device's usual traffic.

| Detection | Rule | Severity |
|---|---|---|
| Port Scan | 15 different TCP ports on the same device within 10 seconds | High |
| UDP Port Scan | 10 different UDP service ports (1–1023) on the same device within 10 seconds | High |
| SYN Flood | 100 SYN packets to the same service (IP and port) within 5 seconds, from one source or from at least 20 different (possibly spoofed) addresses | Critical |
| ICMP Flood | 50 ICMP requests to the same device within 10 seconds (replies and error messages are not counted) | High |
| High DNS Traffic | 100 DNS packets within 10 seconds | Medium |
| Network Sweep | 20 different local devices probed by one source within 15 seconds (ARP requests, pings, TCP SYN, or UDP to service ports) | High |
| Slow Port Scan | 30 different TCP ports on the same device within 15 minutes, for scans too slow for the rule above (`nmap -T1`) | Medium |
| Slow Network Sweep | 30 local addresses that did not answer, probed by one source within 10 minutes | Medium |
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| NDP Spoofing | The IPv6 form of ARP spoofing: the same IPv6 address is announced with a different MAC address within 5 minutes (neighbor advertisements with the override flag) | High |
| New Device | A device with a MAC address never seen on the network joins, after the device list has existed for 30 minutes | Medium (Low for private MAC addresses) |
| Unusual Traffic | After learning a device for 60 active minutes: it sends 5 times its usual amount and at least 1,000 packets in a minute, and fewer than a quarter of them are answered | Medium |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

Both IPv4 and IPv6 traffic is analyzed (ICMPv6 is counted as ICMP). The scan rules count ports per target device, so a program that connects to many different servers (a browser, a torrent client) is not a scan. The UDP rule counts only well-known service ports, so DNS replies and other answers sent to random high ports do not trigger it. A port scan looks at many ports of one device; a network sweep looks at many devices, usually on one or a few ports, the way `nmap -sn`, `fping`, or a worm looking for open SMB shares does. Only probes count (replies do not), and only local addresses (`10.x`, `172.16–31.x`, `192.168.x`, link-local, and IPv6 unique local addresses), so a browser connecting to many websites is not a sweep. ARP address-conflict probes and announcements are ignored. Longer gaps between MAC changes are treated as normal DHCP address reassignment, not ARP spoofing; `ARP_SPOOF_WINDOW` sets this time for ARP and IPv6 (NDP) alike. Rules use each packet's capture time, so a burst that is processed late is still judged by when it happened.

## Slow Scans

The scan and sweep rules above look at a few seconds, so a scanner that waits between probes (`nmap -T1` waits 15 seconds) slips under them. Two slower checks catch these, with Medium severity because a longer window leaves more room for normal traffic:

- **Slow port scan:** 30 different TCP ports on one device within 15 minutes. Each port's last attempt is kept, so memory does not grow with the window.
- **Slow network sweep:** 30 local addresses probed within 10 minutes that **did not answer**. A router that refreshes its devices with ARP every minute, or a smart home hub polling its devices, probes many addresses too, but those devices answer. A scan of a home network mostly hits unused addresses that stay silent.

Both checks start counting again after an alert, so a scan that keeps going raises one alert per 30 ports or addresses, not one every 30 seconds. A scan fast enough for the normal rules is not reported a second time. Trusted devices exempt from `scan` or `sweep` are exempt from these checks too.

**What they can mistake for a scan:** a program that connects to 30 different ports of one server within 15 minutes, for example passive FTP transfers of many files, or a developer machine using many services of one test server. Trust that device for `scan`, or raise **Different TCP ports for a slow port scan**.

## New Device

NetWatch reports a device that joins the network with a MAC address it has never seen ([`device_manager.py`](../device_manager.py)):

- **Recognized by MAC address.** A phone that gets a new IP address from the router is not new. Another device that gets an old IP address is new; it is one of the cases a DHCP-based device list gets wrong. A device's IPv4 and IPv6 addresses count as one device.
- **No alerts on the first run.** Every device is new when NetWatch starts with an empty device list, so the rule waits until the list has existed for 30 minutes.
- **Private MAC addresses** (used by current phones and laptops for privacy) are reported with Low severity: some devices change them now and then, so a known phone can look new again.
- **Name and manufacturer.** The alert includes the manufacturer from the MAC address and, if the device announced one at the same time, its name (DHCP or mDNS).
- **Reported once.** The device is saved together with the alert, so the next packets from it raise nothing. A device removed by automatic cleanup (inactive for the whole retention period) is new again when it returns.

The default notification level is Critical, so new devices appear on the dashboard and the Alerts page but do not send an email. Set `NETWATCH_NOTIFY_SEVERITY=MEDIUM` to be notified of them too, or `NETWATCH_NEW_DEVICE_ALERTS=0` to turn the rule off.

## Unusual Traffic (Learned per Device)

The other rules use the same limits for every device. This one learns each local device separately ([`baseline.py`](../baseline.py)):

1. **What is counted.** The packets a local device sends in each minute it is active, and the packets it receives in the same minute. Internet addresses and trusted devices get no profile.
2. **Learning.** When a minute ends, its count updates the device's average and spread (an exponentially weighted mean and variance: the first minutes are a plain average, then the last ~50 active minutes weigh most). Nothing is reported during the first 60 active minutes.
3. **Alert.** A minute is unusual when the device has sent more than all of: its average plus 4 standard deviations, 5 times its average, and 1,000 packets, **and** fewer than a quarter of its packets were answered. The alert is raised as soon as the count crosses the limit, so a flood is reported within seconds, and only once until the device has a normal or quiet minute.
4. **Staying accurate.** An unusual minute is learned only up to the limit, so one attack does not teach NetWatch that floods are normal; a lasting change (a new backup job) is learned slowly. Learned profiles are saved to the database every minute and loaded when capture starts, so a restart does not reset learning. The Devices page shows each device's usual traffic or its learning progress.

**Why replies matter:** a large download or a cloud backup also makes a device send far more packets than usual (acknowledgements or data), but the other side answers. A device flooding a server, as cameras and routers in botnets such as Mirai do, gets almost no replies. In the [evaluation](../evaluation/RESULTS.md) a camera joining a botnet is caught in 20 seconds while a game download and a backup stay quiet.

**What it misses:** data theft by upload gets replies like a backup, and a device that only slowly increases its traffic is learned as normal. The rule counts packets, not bytes.

## Trusted Devices

Some devices are busy by design, for example a Pi-hole that forwards every DNS query in the house. Add them under **Trusted Devices** on the Settings page, one per line, with the rules they may break:

```text
192.168.1.2 dns
192.168.1.40 traffic flood
192.168.1.5
```

| Rule name | Rules it covers |
|---|---|
| `dns` | High DNS Traffic |
| `scan` | Port Scan, UDP Port Scan |
| `sweep` | Network Sweep |
| `flood` | SYN Flood, ICMP Flood |
| `traffic` | Unusual Traffic |

**Trust only what the device needs.** A Pi-hole trusted for `dns` can answer any number of DNS queries, but if it is taken over and starts scanning the network, the scan is still reported. An address without rule names is trusted for all of them, as in earlier versions, so saved settings keep working; `all` means the same. ARP and NDP spoofing are checked for every device, because an attacker would impersonate exactly these. A device that is trusted for only some rules is still learned for unusual traffic.

## Custom Thresholds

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
| `SWEEP_WINDOW` | 15 | seconds |
| `SWEEP_HOST_LIMIT` | 20 | devices |
| `SLOW_SCAN_WINDOW` | 900 | seconds |
| `SLOW_SCAN_PORT_LIMIT` | 30 | ports |
| `SLOW_SWEEP_WINDOW` | 600 | seconds |
| `SLOW_SWEEP_HOST_LIMIT` | 30 | addresses |
| `ANOMALY_LEARNING_MINUTES` | 60 | active minutes per device |
| `ANOMALY_MULTIPLIER` | 5 | times the usual amount |
| `ANOMALY_MIN_PACKETS` | 1000 | packets in a minute |
| `ALERT_COOLDOWN` | 30 | seconds |
| `ARP_SPOOF_WINDOW` | 300 | seconds |

Values must be positive integers. Invalid values are ignored and written to the log.

Per-IP detection state is cleaned up every 60 seconds, so memory usage stays stable during long monitoring sessions.

## Measured Accuracy

The rules are measured with labeled attack and normal-traffic scenarios. See the [results](../evaluation/RESULTS.md) and [how the measurement works](../evaluation/README.md).
