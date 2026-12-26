# Data, Upgrades and Exports

[← Back to the README](../README.md) · [All documentation](README.md)

## Stored Data

NetWatch stores the following packet metadata:

- Capture date and time
- Source and destination IP addresses (IPv4 and IPv6)
- Source and destination ports
- Network protocol
- Packet length

It also stores:

- Security alert type, severity, message, source IP, and whether it has been marked as seen
- Snoozed devices and alert types, and when each snooze ends; ended snoozes are deleted
- Detected device IP and MAC address
- First-seen and last-seen timestamps
- Packet count per device
- Device name and where it was learned (DHCP or mDNS)
- Domains visited per device and hour, with the number of lookups and connections
- Each device's learned usual traffic (average and spread of packets per active minute), for [unusual traffic alerts](detection.md#unusual-traffic-learned-per-device); removed with the device after the retention period

Packet and alert records are written to SQLite in batches, at least once per second or every 1,000 packets. Larger batches matter: opening and closing the database for every batch of 100 packets limited writing to about 2,600 packets per second; batches of 1,000 write about 13,000 into a new database and 7,000 with a million packets already stored (see [Performance](performance.md)). Device packet counts are updated while packets are saved, so the Devices page loads quickly even with a large database.

## Database Upgrades

The database records its schema version inside the file (`PRAGMA user_version`). When a newer NetWatch starts, it upgrades the database step by step with the migrations in [`migrations.py`](../migrations.py):

- **A backup comes first.** Before an existing database is changed, a copy is saved to `data/backups/` (the newest three are kept).
- **Each step is all or nothing.** A step and its version number are written in one transaction, so a failed step leaves the database exactly as it was.
- **No downgrades.** A database created by a newer NetWatch is not opened; NetWatch stops with a clear message instead of risking the data.
- **Databases from before versioning** (any schema since September 2026) are recognized and upgraded too. The tests upgrade a copy of every earlier schema, with data, and check that the result matches a new database.

## Data Retention

Old data is removed in two ways:

- **Automatically:** once per hour, records older than the retention period (default: 30 days) are deleted. The period is set on the Settings page or with `NETWATCH_RETENTION_DAYS`; `0` disables automatic cleanup.
- **Manually:** from the Data Export page, keeping the latest 7, 30, 90, or 365 days.

Each cleanup removes old packet, alert, and domain records, and devices that have not been seen during the retention period. After a manual cleanup the database file is compacted (`VACUUM`), so the freed space goes back to the disk; the Data Export page shows the size before and after.

## Export Options

## Packet CSV

Packet CSV files contain capture time, source and destination IP addresses, source and destination ports, protocol, and packet length.

A maximum of 50,000 packet records can be exported at once.

## Security Alert CSV

Security alert CSV files contain alert time, alert type, severity, source IP address, and alert message.

A maximum of 10,000 alert records can be exported at once.

## Domain Activity CSV

Domain CSV files contain one row per device and domain for the last hour, 24 hours, 7 days or 30 days: device name and IP address, domain, where it was seen (DNS, TLS, HTTP), the number of hits, and when it was first and last seen.

A maximum of 50,000 rows can be exported at once. The file shows which websites people visited; share it only with their knowledge.

## PCAP

NetWatch can export up to 5,000 recent raw packets captured during the current application session.

PCAP files can be opened and analyzed using applications such as Wireshark.
