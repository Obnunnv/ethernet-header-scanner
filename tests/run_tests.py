#!/usr/bin/env python3
"""End-to-end tests for ethscan.

Generates classic pcap fixtures (little/big endian, micro/nanosecond) in a
temporary directory, runs the compiled binary, and checks its output.
Run with `make test`.
"""

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "ethscan")


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def ip4(s):
    return socket.inet_pton(socket.AF_INET, s)


def ip6(s):
    return socket.inet_pton(socket.AF_INET6, s)


def pad(frame, length=60):
    return frame + b"\x00" * max(0, length - len(frame))


def eth(dst, src, ethertype, payload=b""):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def arp_request():
    payload = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + mac("02:00:00:00:00:01")
        + ip4("192.168.1.10")
        + mac("00:00:00:00:00:00")
        + ip4("192.168.1.1")
    )
    return pad(eth("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", 0x0806, payload))


def ipv4(src, dst, proto, payload, ttl=64, ident=0x1234, flags_frag=0x4000):
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident, flags_frag, ttl, proto, 0,
        ip4(src), ip4(dst),
    )
    return header + payload


def tcp(sport, dport, flags=0x02):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags,
                       64240, 0, 0)


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv6(src, dst, nxt, payload, hop=255):
    header = struct.pack("!IHBB16s16s", 0x60000000, len(payload), nxt, hop,
                         ip6(src), ip6(dst))
    return header + payload


def build_frames():
    f1 = arp_request()

    f2 = pad(eth("02:00:00:00:00:02", "02:00:00:00:00:01", 0x0800,
                 ipv4("192.168.1.10", "192.168.1.1", 6,
                      tcp(12345, 80))))

    icmpv6 = bytes.fromhex("8000000000120001")
    f3 = eth("33:33:00:00:00:01", "02:00:00:00:00:01", 0x8100,
             struct.pack("!HH", 0x0064, 0x86DD)
             + ipv6("fe80::1", "ff02::1", 58, icmpv6))

    qinq = struct.pack("!HHHH", 0x2064, 0x8100, 0x00C8, 0x0800)
    f4 = pad(eth("02:00:00:00:00:02", "02:00:00:00:00:03", 0x88A8,
                 qinq + ipv4("10.0.0.1", "10.0.0.2", 17,
                             udp(53, 5353), ttl=32, ident=0x2222)))

    f5 = eth("02:00:00:00:00:04", "02:00:00:00:00:05", 0x88B5,
             bytes(range(46)))

    # Ethernet header is valid, but only 8 bytes of the IPv4 header exist.
    f6 = eth("02:00:00:00:00:02", "02:00:00:00:00:01", 0x0800,
             b"\x45\x00\x00\x28\x00\x00\x00\x00")

    # Captured frame shorter than an Ethernet header.
    f7 = bytes(range(10))

    return [f1, f2, f3, f4, f5, f6, f7]


BASE_TS = 1700000000  # 2023-11-14T22:13:20Z


def build_records(frames):
    records = []
    for i, frame in enumerate(frames, start=1):
        orig_len = len(frame)
        if i == 6:
            orig_len = 60  # IPv4 header was cut short by the capture
        elif i == 7:
            orig_len = 60  # entire Ethernet header was cut short
        records.append((BASE_TS, 1000 + i, frame, orig_len))
    return records


def write_pcap(path, records, endian="<", nsec=False, linktype=1):
    magic = 0xA1B23C4D if nsec else 0xA1B2C3D4
    with open(path, "wb") as f:
        f.write(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0,
                            65535, linktype))
        for ts_sec, frac_us, data, orig_len in records:
            frac = frac_us * 1000 if nsec else frac_us
            f.write(struct.pack(endian + "IIII", ts_sec, frac, len(data),
                                orig_len))
            f.write(data)


EXPECTED_BASIC = "\n".join([
    "#1 2023-11-14T22:13:20.001001Z len=60 dst=ff:ff:ff:ff:ff:ff "
    "src=02:00:00:00:00:01 type=0x0806 (ARP)",
    "#2 2023-11-14T22:13:20.001002Z len=60 dst=02:00:00:00:00:02 "
    "src=02:00:00:00:00:01 type=0x0800 (IPv4)",
    "#3 2023-11-14T22:13:20.001003Z len=66 dst=33:33:00:00:00:01 "
    "src=02:00:00:00:00:01 type=0x8100 (802.1Q VLAN) vlan=100 "
    "inner=0x86dd (IPv6)",
    "#4 2023-11-14T22:13:20.001004Z len=60 dst=02:00:00:00:00:02 "
    "src=02:00:00:00:00:03 type=0x88a8 (802.1ad QinQ) vlan=100,200 "
    "inner=0x0800 (IPv4)",
    "#5 2023-11-14T22:13:20.001005Z len=60 dst=02:00:00:00:00:04 "
    "src=02:00:00:00:00:05 type=0x88b5 (unknown)",
    "#6 2023-11-14T22:13:20.001006Z len=60 cap=22 dst=02:00:00:00:00:02 "
    "src=02:00:00:00:00:01 type=0x0800 (IPv4)",
    "#7 2023-11-14T22:13:20.001007Z len=60 cap=10 "
    "[short frame: truncated Ethernet header]",
])


def run(args, expect=0):
    proc = subprocess.run([BIN] + args, capture_output=True, text=True)
    if proc.returncode != expect:
        raise AssertionError(
            "ethscan %s exited %d, expected %d\n--- stdout ---\n%s"
            "--- stderr ---\n%s" % (" ".join(args), proc.returncode, expect,
                                    proc.stdout, proc.stderr))
    return proc


def check(cond, message):
    if not cond:
        raise AssertionError(message)


def summary(proc):
    for line in proc.stderr.splitlines():
        if "summary:" in line:
            return line
    raise AssertionError("no summary line in stderr: %r" % proc.stderr)


def has_line(proc, needle):
    return needle in proc.stdout.splitlines()


def test_basic(fixture):
    proc = run(["-r", fixture])
    check(proc.stdout.rstrip("\n") == EXPECTED_BASIC,
          "basic output mismatch:\n" + proc.stdout)
    s = summary(proc)
    for part in ("processed=7", "matched=7", "filtered=0", "malformed=1",
                 "bytes=426"):
        check(part in s, "missing %r in summary: %s" % (part, s))


def test_verbose(fixture):
    proc = run(["-r", fixture, "-v"])
    expected_lines = [
        "    ARP: request who-has 192.168.1.1 tell 192.168.1.10",
        "    IPv4: 192.168.1.10 -> 192.168.1.1 proto=TCP(6) ttl=64 "
        "total_len=40",
        "    VLAN: id=100 pcp=0 dei=0 next=0x86dd (IPv6)",
        "    IPv6: fe80::1 -> ff02::1 next=ICMPv6(58) hop_limit=255 "
        "payload_len=8",
        "    VLAN: id=100 pcp=1 dei=0 next=0x8100 (802.1Q VLAN)",
        "    VLAN: id=200 pcp=0 dei=0 next=0x0800 (IPv4)",
        "    IPv4: 10.0.0.1 -> 10.0.0.2 proto=UDP(17) ttl=32 total_len=28",
        "    IPv4: truncated header (need 20 bytes, have 8)",
    ]
    for line in expected_lines:
        check(has_line(proc, line), "missing verbose line %r in:\n%s"
              % (line, proc.stdout))
    check(len(proc.stdout.splitlines()) == 7 + 8,
          "unexpected verbose line count:\n" + proc.stdout)


def test_filters(fixture):
    proc = run(["-r", fixture, "-t", "ipv4"])
    check("#2 " in proc.stdout and "#4 " in proc.stdout
          and "#6 " in proc.stdout, "bug: IPv4 filter output:\n" + proc.stdout)
    check(all("#%d " % n not in proc.stdout for n in (1, 3, 5, 7)),
          "IPv4 filter leaked other frames:\n" + proc.stdout)
    check("matched=3" in summary(proc) and "filtered=4" in summary(proc),
          "IPv4 filter counts: " + summary(proc))

    proc = run(["-r", fixture, "-t", "vlan"])
    check("#3 " in proc.stdout and "#4 " in proc.stdout,
          "VLAN filter output:\n" + proc.stdout)
    check("matched=2" in summary(proc), "VLAN filter counts: "
          + summary(proc))

    proc = run(["-r", fixture, "-t", "arp"])
    check("#1 " in proc.stdout and "matched=1" in summary(proc),
          "ARP filter: " + proc.stdout + summary(proc))

    proc = run(["-r", fixture, "-t", "lldp"])
    check(proc.stdout == "" and "matched=0" in summary(proc),
          "LLDP filter should match nothing")

    proc = run(["-r", fixture, "-t", "0x88b5"])
    check("#5 " in proc.stdout and "matched=1" in summary(proc),
          "numeric EtherType filter: " + proc.stdout)

    proc = run(["-r", fixture, "-t", "ipv6"])
    check("#3 " in proc.stdout and "matched=1" in summary(proc),
          "IPv6 filter: " + proc.stdout)

    proc = run(["-r", fixture, "-t", "86dd"])
    check("#3 " in proc.stdout and "matched=1" in summary(proc),
          "unprefixed hex filter: " + proc.stdout)


def test_count(fixture):
    proc = run(["-r", fixture, "-c", "1"])
    check(proc.stdout.rstrip("\n") == EXPECTED_BASIC.splitlines()[0],
          "count=1 output:\n" + proc.stdout)
    check("processed=1" in summary(proc) and "matched=1" in summary(proc),
          "count=1 summary: " + summary(proc))

    proc = run(["-r", fixture, "-t", "ipv4", "-c", "2"])
    lines = proc.stdout.splitlines()
    check(len(lines) == 2 and lines[0].startswith("#2 ")
          and lines[1].startswith("#4 "), "filtered count output:\n"
          + proc.stdout)
    s = summary(proc)
    check("processed=4" in s and "matched=2" in s and "filtered=2" in s,
          "filtered count summary: " + s)


def test_hexdump(fixture):
    proc = run(["-r", fixture, "-t", "ipv4", "-c", "1", "-x"])
    check("    L3 payload (46 bytes):" in proc.stdout,
          "hexdump header missing:\n" + proc.stdout)
    check("45 00 00 28 12 34 40 00" in proc.stdout,
          "hexdump bytes missing:\n" + proc.stdout)
    check("0000  " in proc.stdout and "|" in proc.stdout,
          "hexdump layout missing:\n" + proc.stdout)


def test_byte_orders(tmp):
    records = build_records(build_frames())
    variants = [
        ("le_us.pcap", "<", False),
        ("be_us.pcap", ">", False),
        ("le_ns.pcap", "<", True),
        ("be_ns.pcap", ">", True),
    ]
    for name, endian, nsec in variants:
        path = os.path.join(tmp, name)
        write_pcap(path, records, endian=endian, nsec=nsec)
        proc = run(["-r", path])
        check(proc.stdout.rstrip("\n") == EXPECTED_BASIC,
              "%s output mismatch:\n%s" % (name, proc.stdout))


def test_corrupt_and_unsupported(tmp):
    frames = build_frames()
    records = build_records(frames)

    pcapng = os.path.join(tmp, "capture.pcapng")
    with open(pcapng, "wb") as f:
        f.write(bytes.fromhex("0a0d0d0a") + struct.pack("<I", 28)
                + bytes.fromhex("4d3c2b1a") + b"\x00" * 16)
    proc = run(["-r", pcapng], expect=1)
    check("pcapng" in proc.stderr, "pcapng error not reported: "
          + proc.stderr)

    non_eth = os.path.join(tmp, "rawip.pcap")
    write_pcap(non_eth, records, linktype=101)
    proc = run(["-r", non_eth], expect=1)
    check("link type 101" in proc.stderr, "link type error not reported: "
          + proc.stderr)

    valid = os.path.join(tmp, "valid.pcap")
    write_pcap(valid, records)
    with open(valid, "rb") as f:
        blob = f.read()
    cut = os.path.join(tmp, "cut.pcap")
    with open(cut, "wb") as f:
        f.write(blob[:-5])
    proc = run(["-r", cut], expect=1)
    check("truncated record data" in proc.stderr,
          "truncated data error not reported: " + proc.stderr)
    check(len(proc.stdout.splitlines()) == 6,
          "frames before truncation should still print:\n" + proc.stdout)
    check("processed=6" in summary(proc), "cut pcap summary: "
          + summary(proc))

    missing = run(["-r", os.path.join(tmp, "does-not-exist.pcap")], expect=1)
    check("cannot open" in missing.stderr, "missing file error: "
          + missing.stderr)

    empty = os.path.join(tmp, "empty.pcap")
    open(empty, "wb").close()
    proc = run(["-r", empty], expect=1)
    check("too short" in proc.stderr, "empty file error: " + proc.stderr)

    bad = os.path.join(tmp, "bad.pcap")
    with open(bad, "wb") as f:
        f.write(b"not a pcap file at all, definitely not")
    proc = run(["-r", bad], expect=1)
    check("not a classic pcap" in proc.stderr, "bad magic error: "
          + proc.stderr)


class Skip(Exception):
    """Raised when an optional test cannot run in this environment."""


def test_live_loopback(tmp):
    missing = [tool for tool in ("unshare", "ip", "timeout")
               if shutil.which(tool) is None]
    if missing:
        raise Skip("%s not found" % ", ".join(missing))
    probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True)
    if probe.returncode != 0:
        raise Skip("unprivileged user namespaces are unavailable")

    out = os.path.join(tmp, "live.out")
    err = os.path.join(tmp, "live.err")
    script = r"""
set -eu
ip link set lo up
timeout 5 "$1" -i lo -c 1 -v -t ipv4 > "$2" 2> "$3" &
pid=$!
sleep 0.3
python3 - <<'PY'
import socket
receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver.bind(("127.0.0.1", 0))
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sender.sendto(b"hello-ethscan", receiver.getsockname())
receiver.close()
sender.close()
PY
wait "$pid"
"""
    proc = subprocess.run(
        ["unshare", "-Urn", "sh", "-c", script, "sh", BIN, out, err],
        capture_output=True, text=True, timeout=15,
    )
    stdout = ""
    stderr = ""
    if os.path.exists(out):
        with open(out) as f:
            stdout = f.read()
    if os.path.exists(err):
        with open(err) as f:
            stderr = f.read()
    if proc.returncode != 0:
        raise AssertionError(
            "live loopback capture failed (rc=%d)\n--- stdout ---\n%s"
            "--- stderr ---\n%s\n--- unshare stderr ---\n%s"
            % (proc.returncode, stdout, stderr, proc.stderr))
    check("type=0x0800 (IPv4)" in stdout,
          "live capture did not show IPv4 frame:\n" + stdout)
    check("    IPv4: 127.0.0.1 -> 127.0.0.1 proto=UDP(17)" in stdout,
          "live capture did not decode loopback UDP packet:\n" + stdout)
    check("matched=1" in stderr and "processed=1" in stderr,
          "live capture summary:\n" + stderr)


def test_cli(fixture):
    proc = run(["--help"])
    check("Usage:" in proc.stdout and "-i <interface>" in proc.stdout,
          "help text:\n" + proc.stdout)
    proc = run(["-h"])
    check("Usage:" in proc.stdout, "-h help text missing")

    run([], expect=2)
    run(["-i", "lo", "-r", fixture], expect=2)
    run(["-r", fixture, "-c", "0"], expect=2)
    run(["-r", fixture, "-c", "abc"], expect=2)
    run(["-r", fixture, "-c", "-3"], expect=2)
    run(["-r", fixture, "-t", "bogus"], expect=2)
    run(["-r", fixture, "-t", "0x10000"], expect=2)
    run(["-r", fixture, "-p"], expect=2)
    run(["-r", fixture, "-q"], expect=2)
    run(["-r"], expect=2)
    run(["-r", fixture, "extra"], expect=2)

    proc = run(["-i", "ethscan-no-such-iface", "-c", "1"], expect=1)
    check("unknown interface" in proc.stderr,
          "unknown interface error: " + proc.stderr)


TESTS = [
    ("basic parsing", test_basic),
    ("verbose decoding", test_verbose),
    ("EtherType filters", test_filters),
    ("frame count", test_count),
    ("hex dump", test_hexdump),
    ("byte orders and timestamp precision", test_byte_orders),
    ("corrupt and unsupported pcaps", test_corrupt_and_unsupported),
    ("live loopback capture", test_live_loopback),
    ("command line handling", test_cli),
]

TMP_TESTS = {test_byte_orders, test_corrupt_and_unsupported,
             test_live_loopback}


def main():
    if not os.path.exists(BIN):
        print("error: %s not built; run 'make' first" % BIN, file=sys.stderr)
        return 2

    failed = 0
    with tempfile.TemporaryDirectory(prefix="ethscan-tests-") as tmp:
        fixture = os.path.join(tmp, "fixture.pcap")
        write_pcap(fixture, build_records(build_frames()))

        for name, fn in TESTS:
            try:
                if fn in TMP_TESTS:
                    fn(tmp)
                else:
                    fn(fixture)
            except Skip as exc:
                print("skip  %s (%s)" % (name, exc))
            except AssertionError as exc:
                failed += 1
                print("FAIL  %s\n      %s" % (name, exc))
            else:
                print("ok    %s" % name)

    if failed:
        print("\n%d test(s) failed" % failed)
        return 1
    print("\nall %d tests passed" % len(TESTS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
