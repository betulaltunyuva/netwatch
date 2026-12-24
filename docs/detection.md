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
| ARP Spoofing | The same IP address is announced with a different MAC address within 5 minutes | High |
| Unusual Traffic | After learning a device for 60 active minutes: it sends 5 times its usual amount and at least 1,000 packets in a minute, and fewer than a quarter of them are answered | Medium |
| Alert Cooldown | Prevents the same alert from repeating for 30 seconds | — |

Both IPv4 and IPv6 traffic is analyzed (ICMPv6 is counted as ICMP). The scan rules count ports per target device, so a program that connects to many different servers (a browser, a torrent client) is not a scan. The UDP rule counts only well-known service ports, so DNS replies and other answers sent to random high ports do not trigger it. A port scan looks at many ports of one device; a network sweep looks at many devices, usually on one or a few ports, the way `nmap -sn`, `fping`, or a worm looking for open SMB shares does. Only probes count (replies do not), and only local addresses (`10.x`, `172.16–31.x`, `192.168.x`, link-local, and IPv6 unique local addresses), so a browser connecting to many websites is not a sweep. ARP address-conflict probes and announcements are ignored. Longer gaps between MAC changes are treated as normal DHCP address reassignment, not ARP spoofing. Rules use each packet's capture time, so a burst that is processed late is still judged by when it happened.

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

**Trust only what the device needs.** A Pi-hole trusted for `dns` can answer any number of DNS queries, but if it is taken over and starts scanning the network, the scan is still reported. An address without rule names is trusted for all of them, as in earlier versions, so saved settings keep working; `all` means the same. ARP spoofing is checked for every device, because an attacker would impersonate exactly these. A device that is trusted for only some rules is still learned for unusual traffic.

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
| `ANOMALY_LEARNING_MINUTES` | 60 | active minutes per device |
| `ANOMALY_MULTIPLIER` | 5 | times the usual amount |
| `ANOMALY_MIN_PACKETS` | 1000 | packets in a minute |
| `ALERT_COOLDOWN` | 30 | seconds |
| `ARP_SPOOF_WINDOW` | 300 | seconds |

Values must be positive integers. Invalid values are ignored and written to the log.

Per-IP detection state is cleaned up every 60 seconds, so memory usage stays stable during long monitoring sessions.

## Measured Accuracy

The rules are measured with labeled attack and normal-traffic scenarios. See the [results](../evaluation/RESULTS.md) and [how the measurement works](../evaluation/README.md).
