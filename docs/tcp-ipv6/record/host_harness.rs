// Host harness for the TCP-over-IPv6 wire builder (diff step, rung 12).
//
// Compiles kernel/src/net.rs on the host (with a stub kalloc -- the
// only external item net.rs needs, inside wire_bounds_selftest which
// this harness never calls) and emits build_tcp6 frames for the same
// case matrix as ref_tcp6.py, as JSON lines: {"case": name,
// "frame": "<hex>", "len": n}. diff.py compares byte-for-byte.
//
// Build: rustc -O --edition 2021 host_harness.rs -o host_harness
// Run:   ./host_harness > harness.json
mod kalloc {
    // Same signatures as the kernel's kalloc fns (kmalloc safe,
    // kfree unsafe), so net.rs compiles unchanged on the host.
    pub fn kmalloc_zalloc(_n: usize) -> *mut u8 {
        core::ptr::null_mut()
    }
    pub unsafe fn kfree(_p: *mut u8) {}
}

#[path = "../../../kernel/src/net.rs"]
mod net;

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn ll(mac: [u8; 6]) -> [u8; 16] {
    net::ll_addr(mac)
}

fn emit(
    name: &str,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) {
    let mut f = [0u8; 70_000];
    let n = net::build_tcp6(
        &mut f, dst_mac, src_mac, &src, &dst, sport, dport, seq, ack, flags, options,
        payload,
    );
    println!(
        "{{\"case\": \"{name}\", \"frame\": \"{}\", \"len\": {n}}}",
        hex(&f[..n])
    );
}

fn main() {
    const MAC_A: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x01];
    const MAC_B: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];
    const LO: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll_a = ll(MAC_A);
    let ll_b = ll(MAC_B);
    const MSS: [u8; 4] = [2, 4, 0x05, 0xb4];
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;
    const FIN: u8 = 0x01;

    emit("syn_lo", MAC_A, MAC_A, LO, LO, 49152, 9091, 0x11223344, 0, SYN, &[], &[]);
    emit("synack_lo", MAC_A, MAC_A, LO, LO, 9091, 49152, 0x55667788, 0x11223345, SYN | ACK, &[], &[]);
    emit("ack_lo", MAC_A, MAC_A, LO, LO, 49152, 9091, 0x11223345, 0x55667789, ACK, &[], &[]);
    emit("data_lo", MAC_A, MAC_A, LO, LO, 49152, 9091, 0x11223345, 0x55667789, PSH | ACK, &[], b"rustux over tcp");
    emit("data_rev_lo", MAC_A, MAC_A, LO, LO, 9091, 49152, 0x55667789, 0x11223354, PSH | ACK, &[], b"rustux6 reply");
    emit("fin_lo", MAC_A, MAC_A, LO, LO, 49152, 9091, 0x11223354, 0x55667789, FIN | ACK, &[], &[]);
    emit("rst_lo", MAC_A, MAC_A, LO, LO, 9091, 49152, 0, 0x11223345, RST, &[], &[]);
    emit("syn_mss_ll", MAC_B, MAC_A, ll_a, ll_b, 49152, 7, 0x11223344, 0, SYN, &MSS, &[]);
    emit("synack_mss_ll", MAC_A, MAC_B, ll_b, ll_a, 7, 49152, 0x55667788, 0x11223345, SYN | ACK, &MSS, &[]);
    let big = [b'x'; 66_000];
    emit("oversize", MAC_A, MAC_A, LO, LO, 49152, 9091, 1, 1, ACK, &[], &big);
}
