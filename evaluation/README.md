# Detection Evaluation

This folder measures how well NetWatch's detection rules work, instead of
assuming it. It replays labeled traffic through the same packet pipeline as
live capture (`NetworkMonitor.process_packet` → `ThreatDetector`) with the
default thresholds and checks two things:

- **Attacks:** is the expected alert raised, for the right source, and how fast?
- **Normal traffic:** does everyday home-network activity stay quiet?

The latest results are in **[RESULTS.md](RESULTS.md)**.

## Running It

```powershell
# Print the report (about 20 seconds, needs no administrator rights)
python -m evaluation.evaluate

# Regenerate RESULTS.md after changing a rule
python -m evaluation.evaluate --output evaluation/RESULTS.md

# Save every scenario as a PCAP file you can open in Wireshark
python -m evaluation.evaluate --write-pcaps evaluation/pcaps

# Run your own capture through the rules
python -m evaluation.evaluate --replay capture.pcap
python -m evaluation.evaluate --replay capture.pcap --trusted 192.168.1.5

# Leave out the slower run with all normal traffic at once (about 5 minutes)
python -m evaluation.evaluate --skip-mixed
```

Nothing is written to the database and no packet is sent to the network.
`tests/test_evaluation.py` runs every scenario in CI, so a rule change that
breaks a scenario, or fixes a known miss, fails the tests until the results
here are updated.

## How the Scenarios Are Built

Each scenario in [`scenarios.py`](scenarios.py) is generated with Scapy and
models how a known tool or a normal activity behaves on the wire: packet
types, flags, ports, rates and the replies the other side sends. For example,
the nmap scans send one SYN per port in nmap's port order and the target
answers with SYN/ACK or RST; the UDP scan's ICMP replies are rate-limited the
way Linux does it. Timestamps start from a fixed point and random values use
a fixed seed, so every run gives the same numbers.

| Attacks | Normal traffic |
|---|---|
| nmap SYN scan at default, slow (`-T2`) and very slow (`-T1`) timing | Opening 12 websites |
| nmap UDP scan (`-sU`) | Video streaming over QUIC (UDP 443) |
| SYN flood from one source and from spoofed sources | A Windows PC joining the network |
| ICMP ping flood, with the victim replying | A Pi-hole forwarding DNS at a busy hour |
| ARP spoofing of the router, and the same over IPv6 (NDP) | A BitTorrent client connecting to peers |
| DNS tunnel / exfiltration | Uptime monitor, DHCP address reuse, speed test |
| Host discovery with ARP (`nmap -sn`), a ping sweep (`fping -g`), and a very slow sweep | A router refreshing 35 devices with ARP, and over IPv6 |
| A worm trying SMB (port 445) on 100 local addresses | A smart home hub polling 15 devices |
| A security camera joining a botnet after an hour of normal traffic | A laptop downloading a game update, a NAS uploading a backup |

## What the Numbers Do Not Mean

- The traffic is **modeled, not recorded**. It follows the documented
  behavior of each tool, but real networks are noisier. Use `--replay` with
  your own captures to check your network.
- Each scenario first runs alone. **Everything at Once** in the results then
  replays all normal scenarios on one timeline and each attack inside them, so
  a busy device that would cross a threshold only together with other traffic
  shows up there. It is still modeled traffic, at the busiest moment of a
  modeled evening, not a recording.
- Results are for the **default thresholds**. Changing them on the Settings
  page moves the balance between missed attacks and false alarms.
- 29 scenarios are a small sample. They are chosen to cover each rule and the
  everyday traffic most likely to trip it, not to estimate real-world rates.

## Known Misses

| Scenario | Why | What you can do |
|---|---|---|
| Very slow host discovery, inside busy traffic | 35 of the 60 addresses it probes are live devices that the router refreshes with ARP, so they answer. The slow sweep rule counts only addresses that do not answer, which keeps the router's own refreshes from looking like a sweep; 25 unanswered addresses stay below the limit of 30. A slow sweep of the whole subnet in the same traffic is caught after 99 seconds. | Lower **Unanswered local addresses for a slow sweep** on the Settings page if attackers on your network may target known devices slowly; expect more alarms from devices that check many neighbors. |
| Pi-hole at a busy hour, default settings | 15 DNS queries per second is above the 10 per second limit, and it is real traffic. | Add the Pi-hole to **Trusted Devices** for the DNS rule only (`192.168.1.5 dns`). The next row of the results shows that this removes the alarm, while scans and floods from the Pi-hole are still reported. |

## What the First Measurement Changed

The first run, on the original 17 scenarios, found five problems. Each one was
fixed in the rules and is now covered by a test:

| Problem found | Fix |
|---|---|
| BitTorrent (40 peers, 40 ports) was reported as a **port scan** | The port scan rule counts ports **per target device**, like the UDP scan rule. |
| An nmap scan also raised a **SYN flood** | The SYN flood rule counts SYNs **per target service** (IP and port). |
| In a ping flood the **victim** was reported too, for sending replies | Echo replies and ICMP error messages are not counted. |
| A SYN flood from **spoofed sources** was missed | A second check counts SYNs to one service from many different addresses. |
| A Pi-hole raised **high DNS traffic** | New **Trusted Devices** setting. ARP spoofing is still checked for them. |

Detection rules also use the packet's capture time instead of the moment it
is processed, so a burst that is processed late, or a replayed capture, is
judged by when it really happened.

| | Before | After |
|---|---|---|
| Attacks detected | 7 / 9 | 8 / 9 |
| Normal scenarios with a false alarm (default settings) | 2 / 8 | 1 / 8 |
| Extra or wrongly attributed alerts during attacks | 2 | 0 |

## Network Sweep Rule

The network sweep rule was added later and measured the same way, with three
sweeps that are detected, one very slow sweep that is a known miss, and two
normal scenarios that probe many local devices without being a sweep. The
measurement found one problem: a ping sweep also raised an **ICMP flood**,
because the flood rule counted pings from one source to any device. ICMP
floods are now counted **per target device**, like the other flood and scan
rules.

| | Before the rule | After |
|---|---|---|
| Attacks detected | 8 / 9 | 11 / 13 |
| Normal scenarios with a false alarm (default settings) | 1 / 8 | 1 / 10 |
| Extra or wrongly attributed alerts during attacks | 0 | 0 |

## Unusual Traffic Rule

The learning rule needs history, so its three scenarios first replay 65
minutes of normal traffic (the default learning time is 60 active minutes)
and then the event. Packets that only differ in time are built once and
copied, so these long scenarios stay fast.

| Scenario | What happens | Result |
|---|---|---|
| Security camera joins a botnet | About 11 packets a minute to its cloud server, then 3,000 unanswered UDP packets a minute to an internet server | Detected after 20 seconds (1,000 packets) |
| Laptop downloads a game update | 15 to 60 packets a minute, then 1,200 acknowledgements a minute for 2,400 received data packets | No alert: the traffic is answered |
| NAS uploads a backup | 5 to 25 packets a minute, then 1,500 data packets a minute, answered by 750 acknowledgements | No alert: the traffic is answered |

Without the reply condition both normal scenarios would raise an alarm,
because both devices send far more packets than they learned. None of the
older rules catches the camera: the flood goes to one port of one internet
server, which is neither a scan, a sweep, nor a SYN or ICMP flood.

| | Before the rule | After |
|---|---|---|
| Attacks detected | 11 / 13 | 12 / 14 |
| Normal scenarios with a false alarm (default settings) | 1 / 10 | 1 / 12 |
| Extra or wrongly attributed alerts during attacks | 0 | 0 |

## Slow Scan Rules

The two known misses were scans too slow for the short windows: one port
every 15 seconds, and one address every 3 seconds. Two slower checks were
added (30 ports on one device in 15 minutes; 30 unanswered local addresses in
10 minutes). Simply making the normal windows longer would also catch them,
but the router refreshing 35 devices with ARP, a normal scenario, would then
look like a sweep: it asks about 35 addresses every minute. The slow sweep
check counts only addresses that did not answer, and those devices answer.

| Scenario | Result |
|---|---|
| Very slow nmap scan (`-T1`) | Detected after 435 seconds (30 ports), once more after 885 seconds |
| Very slow host discovery | Detected after 90 seconds (30 unanswered addresses) |
| Router refreshing 35 devices with ARP | No alert: every device answers |

| | Before the rules | After |
|---|---|---|
| Attacks detected | 12 / 14 | 14 / 14 |
| Normal scenarios with a false alarm (default settings) | 1 / 13 | 1 / 13 |
| Extra or wrongly attributed alerts during attacks | 0 | 0 |

Packet processing speed did not change measurably (3,631 packets per second
in a short benchmark run, within the range in [Performance](../docs/performance.md)).

## IPv6 Neighbor Spoofing Rule

IPv6 has no ARP. Devices announce their addresses with neighbor
advertisements (NDP), and an attacker can announce the router's address with
their own MAC in the same way. The new rule compares these like ARP replies.
Advertisements without the *override* flag do not replace a known address and
are not counted.

The normal scenario added with it, a router and 35 devices refreshing each
other's IPv6 addresses, found a false alarm that was there before: the
router's **answers** were counted as probes, so it was reported for a
**network sweep**. Neighbor advertisements are now treated as replies.

| | Before the rule | After |
|---|---|---|
| Attacks detected | 14 / 15 | 15 / 15 |
| Normal scenarios with a false alarm (default settings) | 2 / 14 | 1 / 14 |
| Extra or wrongly attributed alerts during attacks | 0 | 0 |
