"""Write tiny but valid .pcap / .pcapng files for tests (no third-party packages).

Packets are Ethernet + IPv4 + TCP/UDP/ICMP, built with struct. TShark reads them
exactly like a real capture, so the PCAP pipeline is tested end to end.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class P:
    ts: float
    src: str
    dst: str
    proto: int            # 6 TCP, 17 UDP, 1 ICMP
    sport: int = 0
    dport: int = 0
    payload: int = 0      # payload bytes
    flags: int = 0        # TCP flags


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def frame(p: P) -> bytes:
    body = b"x" * p.payload
    if p.proto == 6:
        l4 = struct.pack("!HHIIBBHHH", p.sport, p.dport, 1, 1, 5 << 4, p.flags, 65535, 0, 0) + body
    elif p.proto == 17:
        l4 = struct.pack("!HHHH", p.sport, p.dport, 8 + len(body), 0) + body
    elif p.proto == 1:
        hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
        csum = _checksum(hdr + body)
        l4 = struct.pack("!BBHHH", 8, 0, csum, 1, 1) + body
    else:
        l4 = body
    total = 20 + len(l4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, p.proto, 0,
                     socket.inet_aton(p.src), socket.inet_aton(p.dst))
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + l4


def write_pcap(path, packets: list[P]) -> None:
    """Classic libpcap, little-endian, microsecond timestamps, Ethernet."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for p in packets:
            data = frame(p)
            sec = int(p.ts)
            usec = int(round((p.ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)


def write_pcapng(path, packets: list[P]) -> None:
    """pcapng: one section header, one Ethernet interface, enhanced packet blocks."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
        f.write(struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20))
        for p in packets:
            data = frame(p)
            pad = (4 - len(data) % 4) % 4
            total = 32 + len(data) + pad
            ts = int(round(p.ts * 1e6))
            f.write(struct.pack("<IIIIIII", 0x00000006, total, 0, ts >> 32, ts & 0xFFFFFFFF,
                                len(data), len(data)))
            f.write(data + b"\0" * pad + struct.pack("<I", total))


def demo_packets(t0: float = 1_700_000_000.0) -> list[P]:
    """12 seconds of traffic: a TCP session, DNS, ping, and a short SYN burst."""
    A, B, C, D, X = "10.0.0.1", "10.0.0.2", "10.0.0.3", "8.8.8.8", "203.0.113.7"
    pk = [
        P(t0 + 0.000, A, B, 6, 5000, 443, 0, SYN),
        P(t0 + 0.010, B, A, 6, 443, 5000, 0, SYN | ACK),
        P(t0 + 0.030, A, B, 6, 5000, 443, 100, ACK | PSH),
        P(t0 + 0.070, B, A, 6, 443, 5000, 300, ACK | PSH),
        P(t0 + 0.100, A, B, 6, 5000, 443, 0, FIN | ACK),
        P(t0 + 1.000, C, D, 17, 53000, 53, 40),
        P(t0 + 1.002, D, C, 17, 53, 53000, 120),
        P(t0 + 6.000, C, D, 1, payload=56),
        P(t0 + 6.001, D, C, 1, payload=56),
    ]
    # SYN burst from one attacker port to the web server in window 3 (10-12 s)
    for i in range(20):
        pk.append(P(t0 + 10.0 + i * 0.001, X, B, 6, 40000, 443, 0, SYN))
    return pk
