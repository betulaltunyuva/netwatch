# Domain Visibility and Device Identification

[← Back to the README](../README.md) · [All documentation](README.md)

## Which domains do devices connect to?

NetWatch reads domain names that are sent **without encryption** at the start of a connection. Page contents, full URLs, and passwords are never read or decrypted.

| Source | What is read | Example |
|---|---|---|
| DNS | The domain a device asks its DNS server to look up | `www.wikipedia.org` |
| TLS (HTTPS) | The Server Name Indication (SNI) in the TLS ClientHello | `github.com` |
| HTTP | The `Host` header of plain HTTP requests | `neverssl.com` |

Modern browsers send a large ClientHello that can be split across two TCP packets; NetWatch reassembles it so the server name is not missed. Reverse lookups (`*.arpa`) and local names (`*.local`) are ignored.

Visits are stored per device, domain, and hour, so the database does not grow with every request. The **Domains** page shows the top domains and which device connected to which domain, and can be filtered by device, text, and time range (1 hour to 30 days).

## Which device is this?

| Information | Source |
|---|---|
| Name | DHCP hostname that devices send when they join the network, or mDNS / Bonjour announcements (e.g. `Betuls-iPhone.local`) |
| Manufacturer | First half of the MAC address (OUI), looked up in the offline IEEE database bundled with Scapy — no internet request |
| Private MAC | Phones and laptops that use a randomized MAC address on each network are marked as *Private (randomized) MAC* |
| This computer | The computer running NetWatch is recognized by its own IPv4 and IPv6 addresses |

### IPv6 devices

Devices are found from private IPv4 addresses (`10.x`, `172.16–31.x`, `192.168.x`) and from **local IPv6 addresses**: link-local (`fe80::`), which every IPv6 device uses for neighbor discovery, and unique local (`fd00::/8`). A device that uses both appears once: its IPv6 addresses are listed under its IPv4 address when the MAC address is the same, and its domains, traffic and last-seen time are combined. A device that only uses IPv6 gets its own row.

Global IPv6 addresses (from the internet provider) are not used for devices. Phones and computers change their temporary global addresses every few hours for privacy, so counting them would fill the list with copies of the same device, and a global address cannot be told apart from an internet server by the address alone.

## What can NetWatch see?

On a normal home or office network, a computer only sees **its own traffic** and traffic that is broadcast to everyone. This means:

- **Device names and manufacturers** work for all devices, because DHCP, mDNS, and ARP messages are broadcast.
- **Domains** are shown for the computer running NetWatch. To see the domains of other devices, NetWatch must run where all traffic passes, for example on a router, a gateway, or a switch port with port mirroring.

Domains cannot be seen when a device uses DNS over HTTPS, Encrypted Client Hello (ECH), or QUIC (HTTP/3).
