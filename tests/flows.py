"""Synthetic traffic for the generated Suricata rules. Every packet is made here; nothing is captured traffic.

Each case: (name, packets, set of SIDs that must fire, unused). Internal hosts are 10.10.0.0/16.
The cases come from the block lists build.py wrote, so they are empty until iocs.csv holds block rows.
"""
import csv
import ipaddress
import struct
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw

ROOT = Path(__file__).resolve().parent.parent
SERVER, RESOLVER = "10.10.5.10", "203.0.113.9"
_port = [20000]


def tcp(src, dst, dport, data, t0):
    """One complete TCP session with one client message."""
    _port[0] += 1
    sport, t, out = _port[0], t0, []
    for c2s, flags, seq, ack, body in ((1, "S", 1000, 0, b""), (0, "SA", 5000, 1001, b""), (1, "A", 1001, 5001, b""),
                                       (1, "PA", 1001, 5001, data), (0, "A", 5001, 1001 + len(data), b""),
                                       (1, "FA", 1001 + len(data), 5001, b""), (0, "FA", 5001, 1002 + len(data), b""),
                                       (1, "A", 1002 + len(data), 5002, b"")):
        a, b, sp, dp = (src, dst, sport, dport) if c2s else (dst, src, dport, sport)
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=a, dst=b) / TCP(
            sport=sp, dport=dp, flags=flags, seq=seq, ack=ack)
        if body:
            p = p / Raw(body)
        p.time = t
        t += 0.01
        out.append(p)
    return out


def dns(name, t0):
    _port[0] += 1
    p = Ether() / IP(src=SERVER, dst=RESOLVER) / UDP(sport=_port[0], dport=53) / DNS(
        id=_port[0] & 0xffff, rd=1, qd=DNSQR(qname=name))
    p.time = t0
    return [p]


def tls(dst, sni, t0):
    n = sni.encode()
    sn = struct.pack("!HBH", len(n) + 3, 0, len(n)) + n
    ext = struct.pack("!HH", 0, len(sn)) + sn + bytes.fromhex("000a00040002001d")
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return tcp(SERVER, dst, 443, b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs, t0)


def cases():
    rows = list(csv.DictReader(open(ROOT / "iocs.csv", newline="")))
    sids = {r["domain"]: int(r["dns_sid"]) for r in csv.DictReader(open(ROOT / "suricata" / "sid_map.csv", newline=""))}
    live = {r["indicator"] for r in rows if r["type"] == "domain" and r["action"] == "block_and_hunt"}
    nets = [ipaddress.ip_network(v) for v in (ROOT / "feeds" / "edl_block_ipv4.txt").read_text().split()]
    clock, out = [1_760_000_000], []

    def t():
        clock[0] += 3700  # past the one-hour threshold of the IP rules
        return clock[0]

    for d in sids:
        family = [x for x in sids if x in live and (d == x or d.endswith("." + x))]
        out.append((f"dns {d}" if family else f"near-miss: retired dns {d}", dns(d, t()), {sids[x] for x in family}, None))
        out.append((f"sni {d}" if family else f"near-miss: retired sni {d}", tls("198.51.100.7", d, t()), {sids[x] + 1 for x in family}, None))
    for n in nets:
        out.append((f"out {n}", tcp(SERVER, str(n[0]), 443, b"x", t()), {9262001}, None))
    if nets:
        out.append(("inbound", tcp(str(nets[0][0]), SERVER, 443, b"x", t()), {9262002}, None))
    for ip in (r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "hunt_only"):
        out.append((f"near-miss: hunt-only {ip}", tcp(SERVER, ip, 443, b"x", t()), set(), None))
    out.append(("near-miss: address on no list", tcp(SERVER, "198.51.100.7", 443, b"x", t()), set(), None))
    return out
