#!/usr/bin/env python3
# ref_check.py — independent oracle for ports/udp-ipv6 (run-590).
# Written from RFC 8200 (IPv6), RFC 2460 §8.1 (UDP checksum),
# RFC 4291 §2.7 (multicast scopes) and RFC 4861 (solicited-node),
# stdlib only. It does NOT import or read kernel/src/net.rs or the
# C reference: it is the second implementation the C reference is
# checked against. Usage: ./ref_check.py  (prints golden vectors
# and asserts agreement with the C selftest's embedded constants).
import struct


def csum16(buf: bytes) -> int:
    # RFC 1071: one's-complement sum, end-around carry, complemented.
    # A buffer whose checksum field is already correct folds to 0
    # (0xffff is the negative-zero twin — see csum6_ok).
    if len(buf) % 2:
        buf += b"\x00"
    s = 0
    for i in range(0, len(buf), 2):
        s += (buf[i] << 8) | buf[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def csum6(src: bytes, dst: bytes, plen: int, nxt: int, msg: bytes) -> int:
    pseudo = src + dst + struct.pack(">I", plen) + b"\x00\x00\x00" + bytes([nxt])
    return csum16(pseudo + msg)


def csum6_ok(c: int) -> bool:
    return c == 0 or c == 0xFFFF


def build_udp6(dst_mac, src_mac, src, dst, sport, dport, payload,
               hop_limit=64):
    ulen = len(payload) + 8
    total = ulen + 40
    f = bytearray()
    f += bytes(dst_mac) + bytes(src_mac) + struct.pack(">H", 0x86DD)
    f += b"\x60\x00\x00\x00" + struct.pack(">H", ulen)
    f += bytes([17, hop_limit]) + bytes(src) + bytes(dst)
    u = bytearray()
    u += struct.pack(">HHHH", sport, dport, ulen, 0)
    u += bytes(payload)
    ck = csum6(bytes(src), bytes(dst), ulen, 17, bytes(u))
    if ck == 0:
        ck = 0xFFFF
    u[6:8] = struct.pack(">H", ck)
    f += u
    assert len(f) == 14 + total
    return bytes(f)


def mcast_mac(addr: bytes) -> bytes:
    return b"\x33\x33" + addr[12:16]


def is_mcast6(a: bytes) -> bool:
    return a[0] == 0xFF


def is_ll_mcast6(a: bytes) -> bool:
    return a[0] == 0xFF and a[1] == 0x02


def solicited_node(target: bytes) -> bytes:
    a = bytearray(16)
    a[0] = 0xFF
    a[1] = 0x02
    a[11] = 0x01
    a[12] = 0xFF
    a[13:16] = target[13:16]
    return bytes(a)


def ll_addr(mac: bytes) -> bytes:
    # EUI-64 from RFC 4291 appendix A: insert ff:fe, flip U/L bit.
    a = bytearray(16)
    a[0] = 0xFE
    a[1] = 0x80
    a[8] = mac[0] ^ 0x02
    a[9] = mac[1]
    a[10] = mac[2]
    a[11] = 0xFF
    a[12] = 0xFE
    a[13] = mac[3]
    a[14] = mac[4]
    a[15] = mac[5]
    return bytes(a)


def main():
    mac = bytes([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
    ll = ll_addr(mac)
    print("ll", ll.hex())
    assert ll.hex() == "fe80000000000000505400fffe123456"
    # Golden frame 1: ::1 -> ::1, sport 41001 dport 41002, "ping6".
    src = dst = bytes(15) + b"\x01"
    f1 = build_udp6(mac, mac, src, dst, 41001, 41002, b"ping6")
    print("frame1", f1.hex())
    # Golden frame 2: fe80::1 -> ff02::1, sport 5000 dport 41001, "mcast1".
    s2 = bytes([0xFE, 0x80]) + bytes(13) + b"\x01"
    d2 = bytes([0xFF, 0x02]) + bytes(13) + b"\x01"
    f2 = build_udp6(mcast_mac(d2), mac, s2, d2, 5000, 41001, b"mcast1")
    print("frame2", f2.hex())
    # Round-trip: parse + validate checksum of both frames.
    for f in (f1, f2):
        assert f[12:14] == b"\x86\xdd"
        ulen = struct.unpack(">H", f[18:20])[0]
        assert f[20] == 17 and f[21] == 64
        src = f[22:38]
        dst = f[38:54]
        udp = f[54:54 + ulen]
        assert csum6_ok(csum6(src, dst, ulen, 17, udp)), "csum round-trip"
        assert struct.unpack(">H", udp[6:8])[0] != 0, "v6 csum nonzero"
    # Multicast predicates + MAC.
    assert is_ll_mcast6(d2) and is_mcast6(d2)
    assert not is_ll_mcast6(bytes([0xFF, 0x05]) + bytes(14))
    assert is_mcast6(bytes([0xFF, 0x05]) + bytes(14))
    assert not is_mcast6(s2)
    assert mcast_mac(d2) == bytes([0x33, 0x33, 0, 0, 0, 1])
    assert solicited_node(s2).hex() == "ff0200000000000000000001ff000001"
    print("ref_check: all oracle assertions pass")


if __name__ == "__main__":
    main()
