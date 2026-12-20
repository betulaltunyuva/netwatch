# Detection Rules

[← Back to the README](../README.md) · [All documentation](README.md)

NetWatch uses lightweight rule-based threat detection.

| Detection | Rule | Severity |
|---|---|---|
| Port Scan | 15 different TCP ports on the same device within 10 seconds | High |
| UDP Port Scan | 10 different UDP service ports (1–1023) on the same device within 10 seconds | High |
| SYN Flood | 100 SYN packets to the same service (IP and port) within 5 seconds, from one source or from at least 20 different (possibly spoofed) addresses | Critical |
| ICMP Flood | 50 ICMP requests to the same device within 10 seconds (replies and error messages are not counted) | High |
| High DNS Traffic | 100 DNS packets within 10 seconds | Medium |
| Network Sweep | 20 different local devices probed by one source within 15 seconds (ARP requests, pings, TCP SYN, or UDP to service ports) | High |
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

Both IPv4 and IPv6 traffic is analyzed (ICMPv6 is counted as ICMP). The scan rules count ports per target device, so a program that connects to many different servers (a browser, a torrent client) is not a scan. The UDP rule counts only well-known service ports, so DNS replies and other answers sent to random high ports do not trigger it. A port scan looks at many ports of one device; a network sweep looks at many devices, usually on one or a few ports, the way `nmap -sn`, `fping`, or a worm looking for open SMB shares does. Only probes count (replies do not), and only local addresses (`10.x`, `172.16–31.x`, `192.168.x`, link-local, and IPv6 unique local addresses), so a browser connecting to many websites is not a sweep. ARP address-conflict probes and announcements are ignored. Longer gaps between MAC changes are treated as normal DHCP address reassignment, not ARP spoofing. Rules use each packet's capture time, so a burst that is processed late is still judged by when it happened.

## Trusted Devices

Some devices are busy by design, for example a Pi-hole that forwards every DNS query in the house. Add them under **Trusted Devices** on the Settings page and the traffic volume and scan rules will not alert on them. ARP spoofing is still checked for trusted devices, because an attacker would impersonate exactly these.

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
| `ALERT_COOLDOWN` | 30 | seconds |
| `ARP_SPOOF_WINDOW` | 300 | seconds |

Values must be positive integers. Invalid values are ignored and written to the log.

Per-IP detection state is cleaned up every 60 seconds, so memory usage stays stable during long monitoring sessions.

## Measured Accuracy

The rules are measured with labeled attack and normal-traffic scenarios. See the [results](../evaluation/RESULTS.md) and [how the measurement works](../evaluation/README.md).
