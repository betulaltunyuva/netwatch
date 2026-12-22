# Performance

[← Back to the README](../README.md) · [All documentation](README.md)

NetWatch is written in Python and captures with Scapy, so it is not built for high-speed links. This page shows how fast it actually is, what limited it, and what was changed.

## How It Is Measured

```bash
python -m evaluation.benchmark                  # a million stored packets, about 5 minutes
python -m evaluation.benchmark --rows 100000    # quicker
```

[`evaluation/benchmark.py`](../evaluation/benchmark.py) uses a temporary folder, never the real database, and sends nothing to the network. It measures three things:

1. **Packet processing:** normal-traffic scenarios (web browsing, QUIC video, a Windows PC joining the network, a speed test) go through `NetworkMonitor.process_packet`, the same code as live capture: parsing, all detection rules, and domain and device name extraction. The measurement is repeated 7 times with a new monitor each time; the median and the range are reported.
2. **Database writes:** a million packet records spread over 30 days, in capture order, written in the same batches as live capture.
3. **Page queries:** the data behind each page, with the million packets in the database (median of 5 runs).

## Results

A laptop with an 11th-generation Intel processor (Tiger Lake), Windows 11, Python 3.10, 22 December 2026:

| Measurement | Result |
|---|---|
| Packet processing (parse, detection rules, domain names) | **3,264 packets/s** median (2,929 to 3,442 in 7 runs) |
| Database writes in batches of 1,000 | **6,992 packets/s** |
| Database size with 1,000,000 packets | 154 MB |
| Traffic History (last hour) | 29 ms |
| Traffic History (last 30 days) | 136 ms |
| Packet Search (one device, 30 days) | 538 ms |
| Packet Search (port 53, 30 days) | 388 ms |
| Network Devices | 10 ms |
| Alerts (24 hours) | 4 ms |
| Domains (24 hours) | 4 ms |
| Data Export counts | 39 ms |

On the same laptop, packet processing reached **6,900 packets/s** in other runs. Speed changes with the power mode, temperature and other programs, so compare numbers measured in the same session, as below.

**What this means:** a video call is a few hundred packets per second and a 4K video stream (about 25 Mbit/s) around 2,000, which NetWatch keeps up with. A download that fills a 100 Mbit/s line is about 8,000 full-size packets per second, more than NetWatch can process, so some packets are missed during such a download. Database writes are faster than packet processing, so they no longer limit capture, and every page opens in well under a second with a million stored packets.

## What the Measurement Changed

| Problem found | Fix | Before | After |
|---|---|---|---|
| A full copy of every Scapy packet was kept for PCAP export; copying took about half of the processing time | Keep the packet's raw bytes and rebuild the packets only when a PCAP is downloaded | 2,700 packets/s | **6,800 packets/s** (about 2.5×) |
| Every batch of 100 packets opened and closed the database; closing the last connection runs a WAL checkpoint, about 10 ms each time | Batches of up to 1,000 packets, still at least once per second | 2,600 packets/s | **13,600 packets/s** (about 5×) |

Both rows were measured in one session: the processing numbers are the best of three runs of the old and new code, alternating; the write numbers use 30,000 packets in a new database (with a million packets already stored, writes are slower, as in the table above). `PRAGMA synchronous = NORMAL` was also tried and made no difference, so the safer default was kept.
