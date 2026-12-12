//! Rust port of `wrappers.c` + `udp6_wire.c`: the UDP-over-IPv6 wire
//! layer (frame builder, parser, checksum, multicast predicates,
//! route classification, membership match) plus the digest harness.
//! Every function mirrors its C twin byte for byte — same output,
//! same 0-on-overflow contract, same PRNG consumption order in the
//! harness, so `rust-anything diff` proves the two implementations
//! agree over the recorded case corpus.

#![forbid(unsafe_code)]

/// RFC 1071 one's-complement sum, complemented. A buffer whose
/// checksum field is already correct folds to 0.
pub fn csum16(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < buf.len() {
        sum += ((buf[i] as u32) << 8) | buf[i + 1] as u32;
        i += 2;
    }
    if i < buf.len() {
        sum += (buf[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// True when a folded checksum residual is valid (0 or 0xffff).
pub fn csum6_ok(c: u16) -> bool {
    c == 0 || c == 0xffff
}

/// Pseudo-header checksum over src/dst/plen/next + msg. The three
/// parts share one accumulator (NOT per-piece complements — that
/// changes the carry behavior).
pub fn csum6(src: &[u8; 16], dst: &[u8; 16], plen: u32, next: u8, msg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut tail = [0u8; 8];
    tail[..4].copy_from_slice(&plen.to_be_bytes());
    tail[7] = next;
    for part in [src.as_slice(), dst.as_slice(), tail.as_slice(), msg] {
        let mut i = 0;
        while i + 1 < part.len() {
            sum += ((part[i] as u32) << 8) | part[i + 1] as u32;
            i += 2;
        }
        if i < part.len() {
            sum += (part[i] as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// True if `a` is an IPv6 multicast address (ff00::/8).
pub fn is_mcast(a: &[u8; 16]) -> bool {
    a[0] == 0xff
}

/// True if `a` is link-local-scope multicast (ff02::/16).
pub fn is_ll_mcast(a: &[u8; 16]) -> bool {
    a[0] == 0xff && a[1] == 0x02
}

/// Ethernet multicast MAC 33:33:xx:xx:xx:xx (low 32 bits).
pub fn mcast_mac(addr: &[u8; 16]) -> [u8; 6] {
    [0x33, 0x33, addr[12], addr[13], addr[14], addr[15]]
}

/// Solicited-node multicast ff02::1:ff00::/104 for a target.
pub fn solicited_node(target: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0xff;
    out[1] = 0x02;
    out[11] = 0x01;
    out[12] = 0xff;
    out[13..16].copy_from_slice(&target[13..16]);
    out
}

/// EUI-64 link-local from a MAC (RFC 4291 app. A).
pub fn ll_addr(mac: &[u8; 6]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0xfe;
    out[1] = 0x80;
    out[8] = mac[0] ^ 0x02;
    out[9] = mac[1];
    out[10] = mac[2];
    out[11] = 0xff;
    out[12] = 0xfe;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
    out
}

/// Ethernet + IPv6 + UDP datagram into `f`. Fixed 40-byte IPv6
/// header, hop limit 64, no extension headers. The UDP checksum is
/// mandatory: a computed zero is transmitted as 0xffff. Returns the
/// frame length, or 0 when the payload/frame does not fit.
#[allow(clippy::too_many_arguments)]
pub fn build_udp6(
    f: &mut [u8],
    dmac: &[u8; 6],
    smac: &[u8; 6],
    src: &[u8; 16],
    dst: &[u8; 16],
    sport: u16,
    dport: u16,
    pay: &[u8],
) -> usize {
    let plen = pay.len();
    if plen > 0xffff - 8 {
        return 0;
    }
    let ulen = plen + 8;
    if ulen > 0xffff - 40 {
        return 0;
    }
    let total = ulen + 40;
    if f.len() < 14 + total {
        return 0;
    }
    f[..6].copy_from_slice(dmac);
    f[6..12].copy_from_slice(smac);
    f[12] = 0x86;
    f[13] = 0xdd;
    f[14] = 0x60;
    f[15] = 0;
    f[16] = 0;
    f[17] = 0;
    f[18..20].copy_from_slice(&(ulen as u16).to_be_bytes());
    f[20] = 17;
    f[21] = 64;
    f[22..38].copy_from_slice(src);
    f[38..54].copy_from_slice(dst);
    let u = 54;
    f[u..u + 2].copy_from_slice(&sport.to_be_bytes());
    f[u + 2..u + 4].copy_from_slice(&dport.to_be_bytes());
    f[u + 4..u + 6].copy_from_slice(&(ulen as u16).to_be_bytes());
    f[u + 6] = 0;
    f[u + 7] = 0;
    f[u + 8..u + 8 + plen].copy_from_slice(pay);
    let mut ck = csum6(src, dst, ulen as u32, 17, &f[u..u + ulen]);
    if ck == 0 {
        ck = 0xffff;
    }
    f[u + 6..u + 8].copy_from_slice(&ck.to_be_bytes());
    14 + total
}

/// Parsed UDP datagram (payload bounded by the UDP length field).
pub struct UdpParsed {
    pub sport: u16,
    pub dport: u16,
    pub ulen: u16,
    pub cksum: u16,
    pub paylen: usize,
}

/// None on short/truncated/inconsistent length. Checksum is NOT
/// verified here — callers validate via csum6 + csum6_ok.
pub fn parse_udp(buf: &[u8]) -> Option<UdpParsed> {
    if buf.len() < 8 {
        return None;
    }
    let ulen = ((buf[4] as usize) << 8) | buf[5] as usize;
    if ulen < 8 || ulen > buf.len() {
        return None;
    }
    Some(UdpParsed {
        sport: ((buf[0] as u16) << 8) | buf[1] as u16,
        dport: ((buf[2] as u16) << 8) | buf[3] as u16,
        ulen: ulen as u16,
        cksum: ((buf[6] as u16) << 8) | buf[7] as u16,
        paylen: ulen - 8,
    })
}

/// Destination classification for the send path.
pub const ROUTE_LOOPBACK: u64 = 0;
pub const ROUTE_SELF_LL: u64 = 1;
pub const ROUTE_MCAST_LL: u64 = 2;
pub const ROUTE_ONLINK: u64 = 3;
pub const ROUTE_NOROUTE: u64 = 4;

pub fn route_class(dst: &[u8; 16], self_ll: &[u8; 16]) -> u64 {
    const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if *dst == LOOPBACK {
        ROUTE_LOOPBACK
    } else if dst == self_ll {
        ROUTE_SELF_LL
    } else if is_ll_mcast(dst) {
        ROUTE_MCAST_LL
    } else if dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80 {
        ROUTE_ONLINK
    } else {
        ROUTE_NOROUTE
    }
}

/// One socket row for the RX match (mirrors Udp6Sock's demux keys).
#[derive(Clone, Default)]
pub struct Sock {
    pub port: u16,
    pub addr: [u8; 16],
    pub mcast: [[u8; 16]; 4],
    pub nmcast: usize,
    pub peer_set: bool,
    pub peer_port: u16,
    pub peer: [u8; 16],
    pub ns: u8,
}

/// RX demux match: bitmask of socket indices (n <= 8) that take a
/// copy. Unicast matches the FIRST socket only; multicast fans out
/// to every joined member (or socket bound to the group address).
/// A connect()ed socket only accepts its peer.
pub fn udp6_match(
    socks: &[Sock],
    src: &[u8; 16],
    sport: u16,
    dst: &[u8; 16],
    dport: u16,
    ns: u8,
) -> u32 {
    const ANY6: [u8; 16] = [0; 16];
    let mcast = is_mcast(dst);
    let mut mask: u32 = 0;
    if socks.len() > 8 {
        return 0;
    }
    for (i, k) in socks.iter().enumerate() {
        if k.ns != ns || k.port != dport {
            continue;
        }
        if mcast {
            let joined = k.mcast[..k.nmcast.min(4)].iter().any(|g| g == dst);
            if !joined && k.addr != *dst {
                continue;
            }
        } else if k.addr != ANY6 && k.addr != *dst {
            continue;
        }
        if k.peer_set && (k.peer_port != sport || k.peer != *src) {
            continue;
        }
        mask |= 1u32 << i;
        if !mcast {
            break;
        }
    }
    mask
}

// ---- digest harness (mirrors wrappers.c op for op) ----

const POOL: [[u8; 16]; 8] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    [0; 16],
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    [0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
];

const PORTS: [u16; 6] = [41001, 41002, 5000, 9, 53, 0];
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

struct Harness {
    xs: u64,
    fnv: u64,
}

impl Harness {
    fn xnext(&mut self) -> u64 {
        self.xs ^= self.xs << 13;
        self.xs ^= self.xs >> 7;
        self.xs ^= self.xs << 17;
        self.xs
    }

    fn fold(&mut self, v: u64) {
        for i in 0..8 {
            self.fnv ^= (v >> (i * 8)) & 0xff;
            self.fnv = self.fnv.wrapping_mul(1099511628211);
        }
    }

    fn fold_bytes(&mut self, b: &[u8]) {
        self.fold(b.len() as u64);
        for &byte in b {
            self.fnv ^= byte as u64;
            self.fnv = self.fnv.wrapping_mul(1099511628211);
        }
    }
}

/// One digest over nops wire ops. Exported for rust-anything.
pub fn wrap_udp6_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness {
        xs: (seed as u64)
            .wrapping_mul(0x9e3779b97f4a7c15)
            .wrapping_add(seed2 as u64)
            .wrapping_add(0x12345),
        fnv: 1469598103934665603,
    };
    let nops = ((nops_i & 0xff) + 30) as u64;
    let mut frame = [0u8; 1600];
    let mut pay = [0u8; 64];
    let mut flen = 0usize;
    let mut have_frame = false;
    for _ in 0..nops {
        let op = h.xnext() % 6;
        match op {
            0 => {
                let src = POOL[(h.xnext() % 8) as usize];
                let dst = POOL[(h.xnext() % 8) as usize];
                let sport = PORTS[(h.xnext() % 6) as usize];
                let dport = PORTS[(h.xnext() % 6) as usize];
                let plen = (h.xnext() % 49) as usize;
                let dm = if is_mcast(&dst) { mcast_mac(&dst) } else { MAC };
                for slot in pay[..plen].iter_mut() {
                    *slot = (h.xnext() & 0xff) as u8;
                }
                flen = build_udp6(
                    &mut frame,
                    &dm,
                    &MAC,
                    &src,
                    &dst,
                    sport,
                    dport,
                    &pay[..plen],
                );
                have_frame = flen != 0;
                h.fold(flen as u64);
                if have_frame {
                    h.fold_bytes(&frame[..flen]);
                }
            }
            1 => {
                if !have_frame || flen < 54 {
                    h.fold(0xffffffffffffffff);
                    continue;
                }
                let Some(u) = parse_udp(&frame[54..flen]) else {
                    h.fold(0xeeeeeeeeeeeeeeee);
                    continue;
                };
                h.fold(u.sport as u64);
                h.fold(u.dport as u64);
                h.fold(u.ulen as u64);
                h.fold(u.cksum as u64);
                h.fold(u.paylen as u64);
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                src.copy_from_slice(&frame[22..38]);
                dst.copy_from_slice(&frame[38..54]);
                h.fold(csum6_ok(csum6(
                    &src,
                    &dst,
                    u.ulen as u32,
                    17,
                    &frame[54..54 + u.ulen as usize],
                )) as u64);
            }
            2 => {
                let dst = POOL[(h.xnext() % 8) as usize];
                let ll = ll_addr(&MAC);
                h.fold(route_class(&dst, &ll));
                h.fold(is_mcast(&dst) as u64);
                h.fold(is_ll_mcast(&dst) as u64);
                h.fold_bytes(&mcast_mac(&dst));
            }
            3 => {
                let src = POOL[(h.xnext() % 8) as usize];
                let dst = POOL[(h.xnext() % 8) as usize];
                let sport = PORTS[(h.xnext() % 6) as usize];
                let dport = PORTS[(h.xnext() % 6) as usize];
                let ns = (h.xnext() & 1) as u8;
                let mut socks = [Sock::default(), Sock::default(), Sock::default()];
                for s in socks.iter_mut() {
                    let ng = (h.xnext() % 3) as usize;
                    s.port = PORTS[(h.xnext() % 6) as usize];
                    s.addr = POOL[(h.xnext() % 8) as usize];
                    for slot in s.mcast[..ng].iter_mut() {
                        *slot = POOL[4 + (h.xnext() % 2) as usize];
                    }
                    s.nmcast = ng;
                    s.peer_set = (h.xnext() & 1) != 0;
                    s.peer_port = PORTS[(h.xnext() % 6) as usize];
                    s.peer = POOL[(h.xnext() % 8) as usize];
                    s.ns = (h.xnext() & 1) as u8;
                }
                h.fold(udp6_match(&socks, &src, sport, &dst, dport, ns) as u64);
            }
            4 => {
                let src = POOL[(h.xnext() % 8) as usize];
                let dst = POOL[(h.xnext() % 8) as usize];
                let mlen = (h.xnext() % 65) as usize;
                for slot in pay[..mlen].iter_mut() {
                    *slot = (h.xnext() & 0xff) as u8;
                }
                let c = csum6(&src, &dst, mlen as u32, 17, &pay[..mlen]);
                h.fold(c as u64);
                h.fold(csum6_ok(c) as u64);
            }
            _ => {
                let mut m = [0u8; 6];
                for slot in m.iter_mut() {
                    *slot = (h.xnext() & 0xff) as u8;
                }
                let ll = ll_addr(&m);
                h.fold_bytes(&ll);
                h.fold_bytes(&solicited_node(&ll));
            }
        }
    }
    h.fnv
}
