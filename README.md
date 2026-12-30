# ethscan — Ethernet Header Scanner

[![CI](https://github.com/Obnunnv/ethernet-header-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Obnunnv/ethernet-header-scanner/actions/workflows/ci.yml)

A small, dependency-free C tool that scans Ethernet frames from a **live Linux
interface** or a **classic pcap file**. For every frame it prints the
destination/source MAC addresses, EtherType, and VLAN tags. With `-v` it also
decodes 802.1Q/802.1ad VLAN tags, IPv4, IPv6, and ARP headers.

No libpcap, no external libraries: just C11, POSIX, and the Linux `AF_PACKET`
socket API.

## Features

- **Live capture** using `AF_PACKET` raw sockets, with optional promiscuous
  mode (`-p`).
- **Offline pcap reader** for classic pcap files: microsecond and nanosecond
  timestamps, little-endian and big-endian files, no libpcap required.
- **Ethernet decoding**: source/destination MAC, EtherType, stacked VLAN tags
  (802.1Q, 802.1ad, legacy QinQ; up to 4 tags).
- **Layer 3 details** (`-v`): IPv4 (addresses, protocol, TTL, total length),
  IPv6 (addresses, next header, hop limit, payload length), ARP
  (request/reply).
- **Filtering** by EtherType (name or number), frame count limit, and
  payload hex dump (`-x`).
- **Robust against bad input**: short frames, truncated VLAN tags and
  truncated pcap records are reported instead of crashing.
- Clear framing: frame lines go to **stdout**, diagnostics and a summary go
  to **stderr**, so output pipes cleanly.

## Build

Requirements: Linux, a C11 compiler (GCC or Clang), and GNU make.
Python 3 is only needed to run the test suite.

```sh
make
```

This produces the `./ethscan` binary.

## Usage

```text
ethscan (-i <interface> | -r <pcap-file>) [options]
```

Exactly one input must be chosen: a live interface or a pcap file.

| Option | Description |
| --- | --- |
| `-i <interface>` | Capture live frames from an interface (needs root or `CAP_NET_RAW`). |
| `-r <file>` | Read frames from a classic pcap file with Ethernet link type. |
| `-c <count>` | Stop after `<count>` matching frames. |
| `-t <type>` | Only show frames with this EtherType (after VLAN tags). Accepts names (`ipv4`, `ipv6`, `arp`, `rarp`, `lldp`, `eapol`, `vlan`) or a number such as `0x0800`. A VLAN TPID (e.g. `0x8100`) matches any tagged frame. |
| `-v` | Decode VLAN, IPv4, IPv6, and ARP headers. |
| `-x` | Hex-dump the payload after the Ethernet/VLAN headers. |
| `-p` | Enable promiscuous mode (live capture only). |
| `-h`, `--help` | Show help. |

### Examples

```sh
# Sniff live traffic on eth0 (root or CAP_NET_RAW required)
sudo ./ethscan -i eth0

# First 20 IPv4 frames, with layer 3 details
sudo ./ethscan -i eth0 -t ipv4 -c 20 -v

# Capture VLAN-tagged frames on wlan0 in promiscuous mode
sudo ./ethscan -i wlan0 -p -t vlan

# Inspect an existing capture file
./ethscan -r capture.pcap -v

# ARP frames only, with a payload hex dump
./ethscan -r capture.pcap -t arp -x
```

Live capture needs `CAP_NET_RAW`. Instead of running as root, you can grant
the capability to the binary:

```sh
sudo setcap cap_net_raw+ep ./ethscan
```

### Sample output

```text
$ ./ethscan -r demo.pcap -v
#1 2023-11-14T22:13:20.001001Z len=60 dst=ff:ff:ff:ff:ff:ff src=02:00:00:00:00:01 type=0x0806 (ARP)
    ARP: request who-has 192.168.1.1 tell 192.168.1.10
#2 2023-11-14T22:13:20.001002Z len=60 dst=02:00:00:00:00:02 src=02:00:00:00:00:01 type=0x0800 (IPv4)
    IPv4: 192.168.1.10 -> 192.168.1.1 proto=TCP(6) ttl=64 total_len=40
#3 2023-11-14T22:13:20.001003Z len=66 dst=33:33:00:00:00:01 src=02:00:00:00:00:01 type=0x8100 (802.1Q VLAN) vlan=100 inner=0x86dd (IPv6)
    VLAN: id=100 pcp=0 dei=0 next=0x86dd (IPv6)
    IPv6: fe80::1 -> ff02::1 next=ICMPv6(58) hop_limit=255 payload_len=8
#4 2023-11-14T22:13:20.001004Z len=60 dst=02:00:00:00:00:02 src=02:00:00:00:00:03 type=0x88a8 (802.1ad QinQ) vlan=100,200 inner=0x0800 (IPv4)
    VLAN: id=100 pcp=1 dei=0 next=0x8100 (802.1Q VLAN)
    VLAN: id=200 pcp=0 dei=0 next=0x0800 (IPv4)
    IPv4: 10.0.0.1 -> 10.0.0.2 proto=UDP(17) ttl=32 total_len=28
#5 2023-11-14T22:13:20.001005Z len=60 dst=02:00:00:00:00:04 src=02:00:00:00:00:05 type=0x88b5 (unknown)
#6 2023-11-14T22:13:20.001006Z len=60 cap=22 dst=02:00:00:00:00:02 src=02:00:00:00:00:01 type=0x0800 (IPv4)
    IPv4: truncated header (need 20 bytes, have 8)
#7 2023-11-14T22:13:20.001007Z len=60 cap=10 [short frame: truncated Ethernet header]

ethscan: summary: processed=7 matched=7 filtered=0 malformed=1 bytes=426
```

`len` is the original frame length and `cap` (shown only when different) is
how many bytes were actually captured. Timestamps are printed in UTC.

### Summary counts

| Field | Meaning |
| --- | --- |
| `processed` | Frames read from the pcap file or received from the socket. |
| `matched` | Frames printed (matches the `-t` filter, if any). |
| `filtered` | Frames dropped by the `-t` filter. |
| `malformed` | Frames with a truncated Ethernet header or invalid/truncated VLAN encapsulation. |
| `bytes` | Sum of original frame lengths. |

### Exit status

- `0` — success (including when a filter matches nothing).
- `1` — I/O error, unsupported/corrupt pcap input, or capture error.
- `2` — invalid command line.

## How it works

- **Live mode** opens an `AF_PACKET`/`SOCK_RAW` socket bound to the chosen
  interface, so it receives complete Ethernet frames. A 250 ms receive timeout
  lets the loop notice `SIGINT`/`SIGTERM` and shut down cleanly.
- **Pcap mode** reads the 24-byte global header, detects file byte order and
  microsecond vs nanosecond timestamp precision from the magic number, checks
  for Ethernet link type, and then iterates over the 16-byte packet records.
- The **Ethernet parser** reads the 14-byte header, then walks nested VLAN
  tags (`0x8100`, `0x88a8`, `0x9100`) until it reaches the effective
  EtherType. Layer 3 is decoded from there.
- The **EtherType filter** is applied to the effective type after VLAN tags
  are stripped. VLAN TPIDs match any frame carrying at least one VLAN tag.

## Tests

```sh
make test
```

The test suite generates synthetic pcap fixtures in a temporary directory and
checks:

- exact frame output for ARP, IPv4, IPv6, VLAN, QinQ, unknown EtherType,
  truncated IPv4, and short frames;
- verbose decoding and payload hex dump;
- EtherType filters, frame count limits, and summary counters;
- little-endian/big-endian and microsecond/nanosecond pcap variants;
- corrupt files, pcapng rejection, non-Ethernet link types, and truncated
  records;
- command line error handling;
- live loopback capture, run inside an unprivileged user + network namespace
  with `unshare -Urn` (skipped automatically if unavailable).

## Limitations

- Classic pcap only, not pcapng. Only the Ethernet link type (DLT 1) is
  supported.
- Live capture is Linux-only (`AF_PACKET`).
- This is a header scanner, not a full protocol analyzer: no TCP/UDP payload
  decoding, IPv4 options parsing, IPv6 extension header walking, or stream
  reassembly.
- VLAN tag stacks deeper than 4 tags are flagged as malformed.
- Only scan networks and capture files you are authorized to inspect.

## License

MIT — see [LICENSE](LICENSE).
