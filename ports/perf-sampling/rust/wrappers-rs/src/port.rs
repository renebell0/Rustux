//! Rust port of `perf_ring.c` (ports/perf-sampling): perf_event
//! sampling ring buffer + sample-record encoding, plus the digest
//! harness `wrap_perf_seq` that `rust-anything diff` replays
//! against the C original.
//!
//! Behaviour recorded against the uapi header
//! (linux/perf_event.h on this host) — see
//! ports/perf-sampling/host-record.txt. The live host oracle
//! could not run (perf_event_open EACCES, paranoid=4), so the
//! record leg is the header, not a live kernel.
//! Core-only on purpose: the ring decision logic here is the
//! same code the kernel uses (`kernel/src/user.rs`, perf_*
//! helpers) — same rules, same tests.
//!
//! C has no error channel: return what the C code returns, and
//! never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

pub const PS_IP: u32 = 1;
pub const PS_TID: u32 = 2;
pub const PS_TIME: u32 = 4;
pub const PS_ADDR: u32 = 8;
pub const PS_ID: u32 = 64;
pub const PS_STREAM_ID: u32 = 512;
pub const PS_CPU: u32 = 128;
pub const PS_PERIOD: u32 = 256;
pub const PS_SUPPORTED: u32 = 1 | 2 | 4 | 8 | 64 | 512 | 128 | 256;

pub const PERF_RECORD_SAMPLE: u32 = 9;
pub const PERF_RECORD_LOST: u32 = 2;
pub const PERF_MISC_USER: u16 = 2;
pub const PERF_MISC_KERNEL: u16 = 1;

/// Sample field values for one PERF_RECORD_SAMPLE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfSample {
    pub ip: u64,
    pub time: u64,
    pub addr: u64,
    pub id: u64,
    pub stream_id: u64,
    pub period: u64,
    pub pid: u32,
    pub tid: u32,
    pub cpu: u32,
    /// PERF_RECORD_MISC_* for the sample header.
    pub misc: u16,
}

fn put16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Size of a PERF_RECORD_SAMPLE for sample_type (0 = unsupported
/// bits present). Includes the 8-byte header.
pub fn sample_size(sample_type: u32, sample_id_all: bool) -> u32 {
    if sample_type & !PS_SUPPORTED != 0 {
        return 0;
    }
    let mut n = 8u32;
    if sample_type & PS_IP != 0 {
        n += 8;
    }
    if sample_type & PS_TID != 0 {
        n += 8;
    }
    if sample_type & PS_TIME != 0 {
        n += 8;
    }
    if sample_type & PS_ADDR != 0 {
        n += 8;
    }
    if sample_type & PS_ID != 0 {
        n += 8;
    }
    if sample_type & PS_STREAM_ID != 0 {
        n += 8;
    }
    if sample_type & PS_CPU != 0 {
        n += 8;
    }
    if sample_type & PS_PERIOD != 0 {
        n += 8;
    }
    if sample_id_all {
        n += 8;
    }
    n
}

/// Encode one sample record at out[0..cap]; returns bytes written
/// (== sample_size) or 0 when it does not fit / type invalid.
/// Field order is the uapi order: IP, TID, TIME, ADDR, ID,
/// STREAM_ID, CPU, PERIOD, then a trailing ID when sample_id_all.
pub fn encode_sample(out: &mut [u8], sample_type: u32, sample_id_all: bool, s: &PerfSample) -> u32 {
    let n = sample_size(sample_type, sample_id_all);
    if n == 0 || (out.len() as u32) < n {
        return 0;
    }
    put32(out, 0, PERF_RECORD_SAMPLE);
    put16(out, 4, s.misc);
    put16(out, 6, n as u16);
    let mut off = 8usize;
    if sample_type & PS_IP != 0 {
        put64(out, off, s.ip);
        off += 8;
    }
    if sample_type & PS_TID != 0 {
        put32(out, off, s.pid);
        put32(out, off + 4, s.tid);
        off += 8;
    }
    if sample_type & PS_TIME != 0 {
        put64(out, off, s.time);
        off += 8;
    }
    if sample_type & PS_ADDR != 0 {
        put64(out, off, s.addr);
        off += 8;
    }
    if sample_type & PS_ID != 0 {
        put64(out, off, s.id);
        off += 8;
    }
    if sample_type & PS_STREAM_ID != 0 {
        put64(out, off, s.stream_id);
        off += 8;
    }
    if sample_type & PS_CPU != 0 {
        put32(out, off, s.cpu);
        put32(out, off + 4, 0); /* reserved */
        off += 8;
    }
    if sample_type & PS_PERIOD != 0 {
        put64(out, off, s.period);
        off += 8;
    }
    if sample_id_all {
        put64(out, off, s.id);
        off += 8;
    }
    off as u32 /* == n */
}

/// Encode a PERF_RECORD_LOST ({type=2, misc=0, size=24, id, lost});
/// returns 24 or 0 when cap < 24.
pub fn encode_lost(out: &mut [u8], id: u64, lost: u64) -> u32 {
    if out.len() < 24 {
        return 0;
    }
    put32(out, 0, PERF_RECORD_LOST);
    put16(out, 4, 0);
    put16(out, 6, 24);
    put64(out, 8, id);
    put64(out, 16, lost);
    24
}

/// Ring placement: Some((new_head, gap)) when a record of rec_len
/// bytes fits with head + rec_len - tail <= data_size after
/// wrapping past the ring end if needed; None = ring full, drop
/// the record and count it lost. data_size must be a nonzero
/// power of two; rec_len must be nonzero and <= data_size.
pub fn ring_reserve(head: u64, tail: u64, data_size: u64, rec_len: u32) -> Option<(u64, u32)> {
    if data_size == 0 || data_size & (data_size - 1) != 0 {
        return None;
    }
    if rec_len == 0 || u64::from(rec_len) > data_size {
        return None;
    }
    if head < tail {
        return None;
    }
    let off = head & (data_size - 1);
    let mut gap = 0u64;
    let mut base = head;
    if off + u64::from(rec_len) > data_size {
        /* Wrap: skip the tail-end gap (ring_put zeroes it) so the
         * record starts at offset 0. Without the wrap the ring
         * would wedge: a head parked at an offset where the next
         * record straddles could never advance again. */
        gap = data_size - off;
        base = head + gap;
    }
    if base - tail + u64::from(rec_len) > data_size {
        return None; /* ring full even after wrapping */
    }
    Some((base + u64::from(rec_len), gap as u32))
}

/// Copy rec at the head offset, zeroing the gap when gap > 0
/// (from ring_reserve). The caller advances its head to the
/// reserved new head only after this returns.
pub fn ring_put(data: &mut [u8], data_size: u64, head: u64, rec: &[u8], gap: u32) {
    let mut off = (head & (data_size - 1)) as usize;
    if gap > 0 {
        /* off + gap == data_size by construction of reserve. */
        for b in &mut data[off..off + gap as usize] {
            *b = 0;
        }
        off = 0;
    }
    data[off..off + rec.len()].copy_from_slice(rec);
}

/// Reader: size of the record at tail, or 0 when no complete
/// valid record is available (empty ring, partial record, or a
/// zero/corrupt header — use ring_is_gap to tell a wrapped gap
/// from corruption).
pub fn ring_peek(data: &[u8], data_size: u64, tail: u64, head: u64) -> u32 {
    if head <= tail || data_size == 0 {
        return 0;
    }
    if head - tail < 8 {
        return 0; /* partial header */
    }
    let off = (tail & (data_size - 1)) as usize;
    if off + 8 > data_size as usize {
        return 0; /* header would straddle: no record starts here */
    }
    let ty = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    if ty != PERF_RECORD_SAMPLE && ty != PERF_RECORD_LOST {
        return 0; /* zero gap / corrupt header */
    }
    let size = u16::from_le_bytes([data[off + 6], data[off + 7]]) as u32;
    if size < 8 || u64::from(size) > data_size {
        return 0;
    }
    if off + size as usize > data_size as usize {
        return 0; /* record would straddle: writer never emits these */
    }
    if head - tail < u64::from(size) {
        return 0; /* partial record */
    }
    size
}

/// True when the 8-byte header at tail is all zero — a wrapped
/// gap the reader must skip (see ring_skip_gap).
pub fn ring_is_gap(data: &[u8], data_size: u64, tail: u64, head: u64) -> bool {
    if head <= tail || data_size == 0 {
        return false;
    }
    let off = (tail & (data_size - 1)) as usize;
    if off + 8 > data_size as usize {
        return true; /* no header fits here: must be the ring end */
    }
    data[off..off + 8].iter().all(|&b| b == 0)
}

/// tail advanced past a gap to the next ring boundary.
pub fn ring_skip_gap(tail: u64, data_size: u64) -> u64 {
    let off = tail & (data_size - 1);
    tail + (data_size - off)
}

/// Zero a 4096-byte mmap page and fill the perf_event_mmap_page
/// fields the kernel publishes: version=1, size=4096,
/// data_offset=4096, data_size=data_pages*4096.
pub fn mmap_page_init(page: &mut [u8; 4096], data_pages: u32) {
    page.fill(0);
    put32(page, 0, 1); /* version */
    put32(page, 72, 4096); /* size */
    put64(page, 1040, 4096); /* data_offset */
    put64(page, 1048, u64::from(data_pages) * 4096); /* data_size */
}

/* --- digest harness (mirrors wrappers.c) --- */

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

struct Fnv(u64);

impl Fnv {
    fn byte(&mut self, b: u8) {
        self.0 ^= u64::from(b);
        self.0 = self.0.wrapping_mul(1099511628211);
    }
    fn u64(&mut self, v: u64) {
        for i in 0..8 {
            self.byte((v >> (i * 8)) as u8);
        }
    }
    fn buf(&mut self, p: &[u8]) {
        for &b in p {
            self.byte(b);
        }
    }
}

/// One digest case: seed drives the PRNG, nops the op count,
/// seed2 the event id / stream id. Byte-identical to
/// wrap_perf_seq in wrappers.c.
pub fn wrap_perf_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let pages: u32 = 1u32 << ((seed & 3) as u32); /* 1/2/4/8 pages */
    let data_size: u64 = u64::from(pages) * 4096;
    let mut data = vec![0u8; data_size as usize];
    let mut page = [0u8; 4096];
    let mut rec = [0u8; 256];
    let mut head: u64 = 0;
    let mut tail: u64 = 0;
    let mut lost_pending: u64 = 0;
    let mut written: u64 = 0;
    let mut dropped: u64 = 0;
    let mut time_now: u64 = 1000;
    let mut sample_type: u32 = PS_IP | PS_TID | PS_TIME;
    let mut sample_id_all = false;
    let ev_id: u64 = if seed2 == 0 { 42 } else { seed2 as u64 };
    let nops: i64 = nops_i.clamp(0, 512);
    let mut rng = XorShift((seed as u64) ^ (seed2 as u64) ^ 0x9e3779b97f4a7c15);
    if rng.0 == 0 {
        rng.0 = 0x9e3779b97f4a7c15;
    }
    let mut fnv = Fnv(14695981039346656037);
    mmap_page_init(&mut page, pages);

    for _ in 0..nops {
        let r = rng.next() % 10;
        if r <= 5 {
            /* Emit one sample (sometimes with an invalid type).
             * RNG consumption order must match wrappers.c exactly. */
            let mut t = sample_type;
            if rng.next().is_multiple_of(8) {
                t |= 32; /* PERF_SAMPLE_CALLCHAIN: invalid -> size 0 */
            }
            let ip = rng.next();
            let pid = rng.next() as u32;
            let tid = rng.next() as u32;
            time_now += rng.next() % 1000000;
            let time = time_now;
            let addr = rng.next();
            let cpu = (rng.next() % 2) as u32;
            let period = 1000 + (rng.next() % 1000000);
            let misc = if rng.next() % 2 == 1 {
                PERF_MISC_USER
            } else {
                PERF_MISC_KERNEL
            };
            let s = PerfSample {
                ip,
                pid,
                tid,
                time,
                addr,
                id: ev_id,
                stream_id: ev_id,
                cpu,
                period,
                misc,
            };
            /* Flush a pending LOST first, like the kernel does. */
            if lost_pending > 0 {
                let ln = encode_lost(&mut rec, ev_id, lost_pending);
                if let Some((nh, gap)) = ring_reserve(head, tail, data_size, ln) {
                    ring_put(&mut data, data_size, head, &rec[..ln as usize], gap);
                    head = nh;
                    lost_pending = 0;
                }
            }
            let n = encode_sample(&mut rec, t, sample_id_all, &s);
            if n == 0 {
                dropped += 1;
            } else if let Some((nh, gap)) = ring_reserve(head, tail, data_size, n) {
                ring_put(&mut data, data_size, head, &rec[..n as usize], gap);
                head = nh;
                written += 1;
            } else {
                lost_pending += 1;
                dropped += 1;
            }
        } else if r == 6 {
            /* Consume one record, skipping zero gaps. */
            let mut sz = ring_peek(&data, data_size, tail, head);
            if sz == 0 && head > tail && ring_is_gap(&data, data_size, tail, head) {
                tail = ring_skip_gap(tail, data_size);
                sz = ring_peek(&data, data_size, tail, head);
            }
            if sz > 0 {
                tail += u64::from(sz);
            }
        } else if r == 7 {
            /* Drain everything available. */
            let mut guard = 0;
            while head > tail && guard < 1000 {
                guard += 1;
                let sz = ring_peek(&data, data_size, tail, head);
                if sz == 0 {
                    if ring_is_gap(&data, data_size, tail, head) {
                        tail = ring_skip_gap(tail, data_size);
                        continue;
                    }
                    break;
                }
                tail += u64::from(sz);
            }
        } else if r == 8 {
            /* Re-init the mmap page (data ring untouched). */
            mmap_page_init(&mut page, pages);
        } else {
            /* Change the sample mix / toggle id_all. */
            let mut bits = 0u32;
            if rng.next() % 2 == 1 {
                bits |= PS_IP;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_TID;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_TIME;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_ADDR;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_ID;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_STREAM_ID;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_CPU;
            }
            if rng.next() % 2 == 1 {
                bits |= PS_PERIOD;
            }
            sample_type = bits;
            sample_id_all = rng.next() % 2 == 1;
        }
    }
    fnv.buf(&data);
    fnv.buf(&page);
    fnv.u64(head);
    fnv.u64(tail);
    fnv.u64(lost_pending);
    fnv.u64(written);
    fnv.u64(dropped);
    fnv.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_sizes() {
        assert_eq!(sample_size(0, false), 8);
        assert_eq!(
            sample_size(PS_IP | PS_TID | PS_TIME | PS_CPU | PS_PERIOD | PS_ID, false),
            56
        );
        assert_eq!(
            sample_size(
                PS_IP | PS_TID | PS_TIME | PS_ADDR | PS_ID | PS_STREAM_ID | PS_CPU | PS_PERIOD,
                false
            ),
            72
        );
        assert_eq!(sample_size(PS_IP, true), 24);
        assert_eq!(sample_size(PS_IP | 32, false), 0);
    }

    #[test]
    fn exact_sample_bytes() {
        let mut buf = [0u8; 64];
        let s = PerfSample {
            ip: 0x1122334455667788,
            pid: 123,
            tid: 456,
            time: 999,
            id: 42,
            stream_id: 42,
            cpu: 1,
            period: 1000000,
            misc: PERF_MISC_USER,
            ..Default::default()
        };
        let n = encode_sample(
            &mut buf,
            PS_IP | PS_TID | PS_TIME | PS_ID | PS_CPU | PS_PERIOD,
            false,
            &s,
        );
        assert_eq!(n, 56);
        let want: [u8; 56] = [
            0x09, 0x00, 0x00, 0x00, 0x02, 0x00, 0x38, 0x00, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
            0x22, 0x11, 0x7b, 0x00, 0x00, 0x00, 0xc8, 0x01, 0x00, 0x00, 0xe7, 0x03, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(&buf[..56], &want);
    }

    #[test]
    fn reserve_wrap_and_gap() {
        assert_eq!(ring_reserve(0, 0, 4096, 56), Some((56, 0)));
        assert_eq!(ring_reserve(0, 0, 4096, 8192), None);
        assert_eq!(ring_reserve(4040, 0, 4096, 56), Some((4096, 0)));
        assert_eq!(ring_reserve(4064, 4000, 4096, 56), Some((4152, 32)));
        assert_eq!(ring_reserve(4064, 0, 4096, 56), None);
        assert_eq!(ring_reserve(4000, 0, 4096, 97), None);
    }

    #[test]
    fn digest_deterministic() {
        assert_eq!(wrap_perf_seq(1, 100, 42), wrap_perf_seq(1, 100, 42));
        assert_ne!(wrap_perf_seq(1, 100, 42), wrap_perf_seq(2, 100, 42));
    }
}
