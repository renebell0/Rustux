#!/usr/bin/env python3
"""Reference TCP-over-IPv6 frame builder (record step, rung 12).

Independent implementation from RFC 8200 (IPv6) + RFC 793 (TCP) +
RFC 4443/RFC 8200 s8.1 (ICMPv6/TCPv6 pseudo-header checksum). Written
from the RFCs, NOT from kernel/src/net.rs -- the byte-exact diff
against the Rust builder (host_harness.rs, which includes net.rs) is
the port verification.

Each case is one Ethernet frame carrying Eth + IPv6 + TCP. Emits
cases.json: [{"case": name, "frame": "<hex>"}] (frame "" + "len": 0
means the builder must reject the input).

Run: python3 ref_tcp6.py   (writes cases.json next to this file)
"""
import json
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))


def csum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum over `data`."""
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def csum6(src: bytes, dst: bytes, plen: int, nxt: int, msg: bytes) -> int:
    """TCPv6/ICMPv6 checksum: pseudo-header + message (RFC 8200 s8.1).

    Straightforward form: sum every 16-bit word of
    src + dst + plen(32b) + zeros(24b) + next(8b) + msg, fold the
    carries, complement. (net.rs sums the complemented parts and
    relies on one's-complement addition identity -- same result.)
    """
    ph = src + dst + struct.pack(">I", plen) + b"\x00\x00\x00" + bytes([nxt])
    return csum(ph + msg)


def check_residual(src: bytes, dst: bytes, seg: bytes) -> bool:
    """A correct segment folds to 0xffff (or 0x0000, the negative-zero
    twin) when summed with its pseudo-header -- the receiver's view."""
    ph = src + dst + struct.pack(">I", len(seg)) + b"\x00\x00\x00" + bytes([6])
    return csum(ph + seg) in (0xFFFF, 0x0000)


def build_tcp6(dst_mac: bytes, src_mac: bytes, src: bytes, dst: bytes,
               sport: int, dport: int, seq: int, ack: int, flags: int,
               options: bytes = b"", payload: bytes = b"",
               hop: int = 64, window: int = 1460) -> bytes:
    """Ethernet + IPv6 + TCP. Returns b"" when the input is rejected
    (options not a multiple of 4 / over 40 bytes, or total length
    past the u16 payload-length field) -- same contract as
    net::build_tcp4."""
    if len(options) % 4 != 0 or len(options) > 40:
        return b""
    hlen = 20 + len(options)
    tlen = hlen + len(payload)
    total = tlen + 40
    if total > 0xFFFF:
        return b""
    # TCP segment with a zero checksum field, then seal it.
    doff_flags = ((hlen // 4) << 12) | flags
    seg = struct.pack(">HHIIHHHH", sport, dport, seq, ack,
                      doff_flags, window, 0, 0) + options + payload
    ck = csum6(src, dst, tlen, 6, seg)
    # RFC 8200 s8.1: a computed zero checksum is transmitted as
    # all-ones -- a zero field means "no checksum" to some stacks.
    if ck == 0:
        ck = 0xFFFF
    seg = seg[:16] + struct.pack(">H", ck) + seg[18:]
    assert check_residual(src, dst, seg), "reference checksum is wrong"
    ip6 = struct.pack(">IHBB", 0x60000000, tlen, 6, hop) + src + dst
    eth = dst_mac + src_mac + struct.pack(">H", 0x86DD)
    return eth + ip6 + seg


def ll(mac: bytes) -> bytes:
    """EUI-64 link-local address from a MAC (u/l bit flipped, fffe
    insert) -- mirrors net::ll_addr."""
    return (b"\xfe\x80" + b"\x00" * 6 + bytes([mac[0] ^ 0x02]) + mac[1:3]
            + b"\xff\xfe" + mac[3:6])


MAC_A = bytes.fromhex("525400123401")
MAC_B = bytes.fromhex("525400123402")
LO = bytes.fromhex("00" * 15 + "01")          # ::1
LL_A = ll(MAC_A)                              # fe80::5054:ff:fe12:3401
LL_B = ll(MAC_B)                              # fe80::5054:ff:fe12:3402
MSS = bytes([2, 4, 0x05, 0xB4])               # kind 2, len 4, MSS 1460

SYN, ACK, RST, PSH, FIN = 0x02, 0x10, 0x04, 0x08, 0x01

CASES = [
    # (name, kwargs) -- the Rust harness mirrors this matrix exactly.
    ("syn_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                    sport=49152, dport=9091, seq=0x11223344, ack=0,
                    flags=SYN)),
    ("synack_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                       sport=9091, dport=49152, seq=0x55667788,
                       ack=0x11223345, flags=SYN | ACK)),
    ("ack_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                    sport=49152, dport=9091, seq=0x11223345,
                    ack=0x55667789, flags=ACK)),
    ("data_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                     sport=49152, dport=9091, seq=0x11223345,
                     ack=0x55667789, flags=PSH | ACK,
                     payload=b"rustux over tcp")),
    ("data_rev_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                         sport=9091, dport=49152, seq=0x55667789,
                         ack=0x11223354, flags=PSH | ACK,
                         payload=b"rustux6 reply")),
    ("fin_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                    sport=49152, dport=9091, seq=0x11223354,
                    ack=0x55667789, flags=FIN | ACK)),
    ("rst_lo", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                    sport=9091, dport=49152, seq=0, ack=0x11223345,
                    flags=RST)),
    ("syn_mss_ll", dict(dst_mac=MAC_B, src_mac=MAC_A, src=LL_A, dst=LL_B,
                        sport=49152, dport=7, seq=0x11223344, ack=0,
                        flags=SYN, options=MSS)),
    ("synack_mss_ll", dict(dst_mac=MAC_A, src_mac=MAC_B, src=LL_B,
                           dst=LL_A, sport=7, dport=49152,
                           seq=0x55667788, ack=0x11223345,
                           flags=SYN | ACK, options=MSS)),
    # Rejection case: payload past the u16 payload-length field.
    ("oversize", dict(dst_mac=MAC_A, src_mac=MAC_A, src=LO, dst=LO,
                      sport=49152, dport=9091, seq=1, ack=1, flags=ACK,
                      payload=b"x" * 66000)),
]


def main() -> None:
    out = []
    for name, kw in CASES:
        frame = build_tcp6(**kw)
        out.append({"case": name, "frame": frame.hex(), "len": len(frame)})
    with open(os.path.join(HERE, "cases.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(f"ref_tcp6: {len(out)} cases -> cases.json")


if __name__ == "__main__":
    main()
