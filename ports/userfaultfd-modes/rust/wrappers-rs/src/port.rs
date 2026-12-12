//! Rust port of core/uffd_model.c — the pure decision logic of the
//! Rustux userfaultfd modes rung (run-570). The C reference is the
//! record side; this file must match it bit for bit, so every
//! arithmetic op is an explicit wrapping op and the scenario harness
//! consumes the PRNG in exactly the same order as the C code.

pub const UFFD_PRESENT: u64 = 1;
pub const UFFD_WRITE: u64 = 2;
pub const UFFD_USER: u64 = 4;
pub const UFFD_WP: u64 = 1 << 10;

pub const UFFD_MODE_MISSING: u64 = 1;
pub const UFFD_MODE_WP: u64 = 2;
pub const UFFD_MODE_MINOR: u64 = 4;
pub const UFFD_WP_ARMED: u8 = 0x08;
pub const UFFD_FEAT_WP: u64 = 1 << 0;
pub const UFFD_FEAT_FORK: u64 = 1 << 1;
pub const UFFD_FEAT_REMAP: u64 = 1 << 2;
pub const UFFD_FEAT_REMOVE: u64 = 1 << 3;
pub const UFFD_FEAT_UNMAP: u64 = 1 << 6;
pub const UFFD_FEAT_SIGBUS: u64 = 1 << 7;
pub const UFFD_FEAT_THREAD_ID: u64 = 1 << 8;
pub const UFFD_FEAT_EXACT: u64 = 1 << 11;
pub const UFFD_FEAT_WP_UNPOP: u64 = 1 << 13;
pub const UFFD_FEAT_POISON: u64 = 1 << 14;
pub const UFFD_FEAT_WP_ASYNC: u64 = 1 << 15;
pub const UFFD_FEAT_MOVE: u64 = 1 << 16;
pub const UFFD_FEATURES: u64 = UFFD_FEAT_WP
    | UFFD_FEAT_FORK
    | UFFD_FEAT_REMAP
    | UFFD_FEAT_REMOVE
    | UFFD_FEAT_UNMAP
    | UFFD_FEAT_SIGBUS
    | UFFD_FEAT_THREAD_ID
    | UFFD_FEAT_EXACT
    | UFFD_FEAT_WP_UNPOP
    | UFFD_FEAT_POISON
    | UFFD_FEAT_WP_ASYNC
    | UFFD_FEAT_MOVE; // 0x1E9CF
pub const UFFD_EV_PAGEFAULT: u8 = 0x12;
pub const UFFD_EV_FORK: u8 = 0x13;
pub const UFFD_EV_REMAP: u8 = 0x14;
pub const UFFD_EV_REMOVE: u8 = 0x15;
pub const UFFD_EV_UNMAP: u8 = 0x16;
pub const UFFD_PF_WRITE: u64 = 1;
pub const UFFD_PF_WP: u64 = 2;

pub const EINVAL: i64 = -22;
pub const ENOMEM: i64 = -12;
pub const EAGAIN: i64 = -11;
pub const EEXIST: i64 = -17;
pub const ENOENT: i64 = -2;
pub const ESRCH: i64 = -3;

#[derive(Clone, Copy, Default)]
pub struct UffdRange {
    pub start: u64,
    pub len: u64,
    pub pml4: u64,
    pub mode: u8,
}

pub fn uffd_mode_ok(mode: u64) -> i64 {
    if mode & !0x7 != 0 || mode == 0 || mode & UFFD_MODE_MINOR != 0 {
        EINVAL
    } else {
        0
    }
}

pub fn uffd_reg_store_mode(mode: u64) -> u8 {
    let mut m = mode as u8;
    if mode & UFFD_MODE_WP != 0 {
        m |= UFFD_WP_ARMED;
    }
    m
}

pub fn uffd_wp_arm(mode: u8, set: bool) -> u8 {
    if set {
        mode | UFFD_WP_ARMED
    } else {
        mode & !UFFD_WP_ARMED
    }
}

pub fn uffd_api_negotiate(req: u64, out: &mut u64) -> i64 {
    if req & !UFFD_FEATURES != 0 {
        return EINVAL;
    }
    *out = UFFD_FEATURES;
    0
}

pub fn uffd_wp_pte_set(e: u64) -> u64 {
    if e & UFFD_USER == 0 {
        return e;
    }
    (e & !UFFD_WRITE) | UFFD_WP
}

pub fn uffd_wp_pte_clear(e: u64, writable: bool) -> u64 {
    if e & UFFD_WP == 0 {
        return e;
    }
    let mut ne = e & !UFFD_WP;
    if writable {
        ne |= UFFD_WRITE;
    }
    ne
}

pub fn uffd_mprot_marker(e: u64, grant_write: bool) -> u64 {
    if grant_write {
        0
    } else {
        e & UFFD_WP
    }
}

pub fn uffd_ev_msg(kind: u8, x: u64, y: u64, z: u64, out: &mut [u64; 4]) {
    match kind {
        1 => {
            out[0] = UFFD_EV_FORK as u64;
            out[1] = x;
            out[2] = 0;
            out[3] = 0;
        }
        2 => {
            out[0] = UFFD_EV_UNMAP as u64;
            out[1] = x;
            out[2] = y;
            out[3] = 0;
        }
        3 => {
            out[0] = UFFD_EV_REMAP as u64;
            out[1] = x;
            out[2] = y;
            out[3] = z;
        }
        4 => {
            out[0] = UFFD_EV_REMOVE as u64;
            out[1] = x;
            out[2] = y;
            out[3] = 0;
        }
        _ => {
            out[0] = UFFD_EV_PAGEFAULT as u64;
            out[1] = x;
            out[2] = y;
            out[3] = z;
        }
    }
}

pub fn uffd_ev_addr(features: u64, addr: u64) -> u64 {
    if features & UFFD_FEAT_EXACT != 0 {
        addr
    } else {
        addr & !0xfff
    }
}

pub fn uffd_ev_ptid(features: u64, pid: u64) -> u64 {
    if features & UFFD_FEAT_THREAD_ID != 0 {
        pid
    } else {
        0
    }
}

pub fn uffd_reg_decide(
    tab: &[UffdRange; 8],
    other: &[UffdRange; 8],
    start: u64,
    len: u64,
    mode: u64,
    pml4: u64,
    slot: &mut i64,
) -> i64 {
    let end = start.wrapping_add(len);
    for o in other.iter() {
        if o.start != 0 && o.pml4 == pml4 && start < o.start.wrapping_add(o.len) && o.start < end {
            return EINVAL;
        }
    }
    for (i, t) in tab.iter().enumerate() {
        if t.start != 0 && start < t.start.wrapping_add(t.len) && t.start < end {
            if t.pml4 != pml4 {
                continue;
            }
            if start >= t.start && end <= t.start.wrapping_add(t.len) {
                *slot = i as i64;
                return 1;
            }
            return EINVAL;
        }
    }
    for (i, t) in tab.iter().enumerate() {
        if t.start == 0 {
            *slot = i as i64;
            return 0;
        }
    }
    let _ = mode;
    ENOMEM
}

pub fn uffd_trim(tab: &mut [UffdRange; 8], idx: usize, start: u64, end: u64) -> i64 {
    let (a, l, p, m) = (tab[idx].start, tab[idx].len, tab[idx].pml4, tab[idx].mode);
    if a == 0 || start >= a.wrapping_add(l) || a >= end {
        return 0;
    }
    let s = if start > a { start } else { a };
    let e = if end < a.wrapping_add(l) {
        end
    } else {
        a.wrapping_add(l)
    };
    if s <= a && e >= a.wrapping_add(l) {
        tab[idx] = UffdRange::default();
    } else if s <= a {
        tab[idx].start = e;
        tab[idx].len = a.wrapping_add(l).wrapping_sub(e);
    } else if e >= a.wrapping_add(l) {
        tab[idx].len = s.wrapping_sub(a);
    } else {
        let free = tab
            .iter()
            .position(|t| t.start == 0)
            .map(|i| i as i64)
            .unwrap_or(-1);
        if free >= 0 {
            let f = free as usize;
            tab[idx].len = s.wrapping_sub(a);
            tab[f].start = e;
            tab[f].len = a.wrapping_add(l).wrapping_sub(e);
            tab[f].pml4 = p;
            tab[f].mode = m;
        } else {
            tab[idx] = UffdRange::default();
        }
    }
    1
}

pub fn uffd_covered(tab: &[UffdRange; 8], start: u64, end: u64, mode: u64) -> i64 {
    let mut cur = start;
    while cur < end {
        let mut adv = cur;
        for t in tab.iter() {
            if t.start != 0
                && t.mode as u64 & mode == mode
                && t.start <= cur
                && t.start.wrapping_add(t.len) > adv
            {
                adv = t.start.wrapping_add(t.len);
            }
        }
        if adv == cur {
            return 0;
        }
        cur = adv;
    }
    1
}

pub fn uffd_copy_need(mode: u64, need: &mut u64) -> i64 {
    if mode & !3 != 0 {
        return EINVAL;
    }
    *need = UFFD_MODE_MISSING | if mode & 2 != 0 { UFFD_MODE_WP } else { 0 };
    0
}

pub fn uffd_cont_mode_ok(mode: u64) -> i64 {
    if mode & !3 != 0 {
        EINVAL
    } else {
        0
    }
}

pub fn uffd_fill_decide(marked: bool, _present: bool, kind: i64) -> i64 {
    if kind == 1 {
        if marked {
            2
        } else {
            0
        }
    } else if marked {
        1
    } else {
        0
    }
}

pub fn uffd_move_mode_ok(mode: u64) -> i64 {
    if mode & !7 != 0 {
        EINVAL
    } else {
        0
    }
}

pub fn uffd_poison_mode_ok(mode: u64) -> i64 {
    if mode & !1 != 0 {
        EINVAL
    } else {
        0
    }
}

pub fn uffd_move_page(
    dst_present: bool,
    src_present: bool,
    allow_holes: bool,
    dst_poisoned: bool,
) -> i64 {
    if !src_present {
        if !allow_holes {
            return ENOENT;
        }
        return 1;
    }
    if dst_poisoned {
        return EEXIST;
    }
    if dst_present {
        return EEXIST;
    }
    0
}

pub fn uffd_remap_entry(
    entry: (u64, u64),
    old: (u64, u64),
    dst: u64,
    new_len: u64,
    ns: &mut u64,
    nl: &mut u64,
) -> i64 {
    let (a, l) = entry;
    let (old_addr, old_len) = old;
    if a == 0 || old_addr >= a.wrapping_add(l) || a >= old_addr.wrapping_add(old_len) {
        return 1;
    }
    let s = if old_addr > a { old_addr } else { a };
    let e = if old_addr.wrapping_add(old_len) < a.wrapping_add(l) {
        old_addr.wrapping_add(old_len)
    } else {
        a.wrapping_add(l)
    };
    *ns = dst.wrapping_add(s.wrapping_sub(old_addr));
    if s == old_addr && e == old_addr.wrapping_add(old_len) {
        *nl = new_len;
    } else {
        *nl = e.wrapping_sub(s);
    }
    0
}

pub fn uffd_fault_class(
    mode: u64,
    features: u64,
    write: bool,
    present: bool,
    marked: bool,
    armed: bool,
) -> i64 {
    let sigbus = features & UFFD_FEAT_SIGBUS != 0;
    let is_async = features & UFFD_FEAT_WP_ASYNC != 0;
    let unpop = features & (UFFD_FEAT_WP_UNPOP | UFFD_FEAT_WP_ASYNC) != 0;
    if mode & UFFD_MODE_MISSING != 0 {
        return if sigbus { 5 } else { 1 };
    }
    if write && mode & UFFD_MODE_WP != 0 {
        if present && marked {
            return if sigbus {
                5
            } else if is_async {
                4
            } else {
                2
            };
        }
        if !present && armed && unpop {
            return if sigbus {
                5
            } else if is_async {
                4
            } else {
                3
            };
        }
    }
    0
}

pub fn uffd_xr(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

pub fn uffd_mix(acc: u64, v: u64) -> u64 {
    let mut acc = acc;
    acc ^= v
        .wrapping_add(0x9e3779b97f4a7c15)
        .wrapping_add(acc << 6)
        .wrapping_add(acc >> 2);
    acc = acc.rotate_left(7);
    acc ^= v.wrapping_mul(0xbf58476d1ce4e5b9);
    acc
}

fn rnd_range(s: &mut u64, n: u64) -> u64 {
    if n == 0 {
        0
    } else {
        uffd_xr(s) % n
    }
}

fn rnd_table(s: &mut u64, tab: &mut [UffdRange; 8]) {
    for t in tab.iter_mut() {
        *t = UffdRange::default();
    }
    let cnt = rnd_range(s, 5);
    for _ in 0..cnt {
        let i = rnd_range(s, 8) as usize;
        tab[i].start = 0x1000 + 0x1000 * rnd_range(s, 8);
        tab[i].len = 0x1000 * (1 + rnd_range(s, 2));
        tab[i].pml4 = if rnd_range(s, 2) == 0 {
            0x10000
        } else {
            0x20000
        };
        tab[i].mode = (1 + rnd_range(s, 3)) as u8;
    }
}

pub fn wrap_uffd(sel: i64, spare: i64) -> u64 {
    let seed = 0x9e3779b97f4a7c15u64
        ^ ((sel as u64).wrapping_add(1)).wrapping_mul(0xbf58476d1ce4e5b9)
        ^ ((spare as u64).wrapping_add(1) << 32);
    let mut s = if seed != 0 { seed } else { 0x123456789abcdef };
    let mut acc = 0x243f6a8885a308d3u64;
    let sc = (sel as u64) % 14;
    let mut tab = [UffdRange::default(); 8];
    let mut other = [UffdRange::default(); 8];
    let mut msg = [0u64; 4];

    match sc {
        0 => {
            for _ in 0..8 {
                let mode = rnd_range(&mut s, 16);
                acc = uffd_mix(acc, uffd_mode_ok(mode) as u64);
                acc = uffd_mix(acc, mode);
            }
        }
        1 => {
            for _ in 0..8 {
                let req = rnd_range(&mut s, 0x20000);
                let mut out = 0xdead;
                let rc = uffd_api_negotiate(req, &mut out);
                acc = uffd_mix(acc, rc as u64);
                acc = uffd_mix(acc, out);
                acc = uffd_mix(acc, req);
            }
        }
        2 => {
            for _ in 0..8 {
                let e = (uffd_xr(&mut s) & 0x000ffffffffff000) | rnd_range(&mut s, 16);
                let w = rnd_range(&mut s, 2) != 0;
                acc = uffd_mix(acc, uffd_wp_pte_set(e));
                acc = uffd_mix(acc, uffd_wp_pte_clear(e, w));
                acc = uffd_mix(acc, uffd_mprot_marker(e, w));
                acc = uffd_mix(acc, e);
            }
        }
        3 => {
            for _ in 0..8 {
                let kind = rnd_range(&mut s, 5) as u8;
                let x = uffd_xr(&mut s);
                let y = uffd_xr(&mut s);
                let z = uffd_xr(&mut s);
                uffd_ev_msg(kind, x, y, z, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
                acc = uffd_mix(acc, kind as u64);
            }
        }
        4 => {
            rnd_table(&mut s, &mut tab);
            rnd_table(&mut s, &mut other);
            for _ in 0..4 {
                let start = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
                let len = 0x1000 * (1 + rnd_range(&mut s, 2));
                let mode = 1 + rnd_range(&mut s, 3);
                let pml4 = if rnd_range(&mut s, 2) == 0 {
                    0x10000
                } else {
                    0x20000
                };
                let mut slot: i64 = -1;
                let rc = uffd_reg_decide(&tab, &other, start, len, mode, pml4, &mut slot);
                acc = uffd_mix(acc, rc as u64);
                acc = uffd_mix(acc, slot as u64);
                acc = uffd_mix(acc, start ^ len ^ mode ^ pml4);
                if rc == 0 {
                    let i = slot as usize;
                    tab[i].start = start;
                    tab[i].len = len;
                    tab[i].pml4 = pml4;
                    tab[i].mode = uffd_reg_store_mode(mode);
                } else if rc == 1 {
                    let i = slot as usize;
                    tab[i].mode |= uffd_reg_store_mode(mode);
                }
            }
        }
        5 => {
            rnd_table(&mut s, &mut tab);
            for _ in 0..4 {
                let idx = rnd_range(&mut s, 8) as usize;
                let start = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
                let end = start + 0x1000 * (1 + rnd_range(&mut s, 2));
                let ch = uffd_trim(&mut tab, idx, start, end);
                acc = uffd_mix(acc, ch as u64);
                acc = uffd_mix(acc, idx as u64);
                for t in tab.iter() {
                    acc = uffd_mix(acc, t.start);
                    acc = uffd_mix(acc, t.len);
                    acc = uffd_mix(acc, t.pml4);
                    acc = uffd_mix(acc, t.mode as u64);
                }
            }
        }
        6 => {
            rnd_table(&mut s, &mut tab);
            for _ in 0..4 {
                let start = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
                let end = start + 0x1000 * (1 + rnd_range(&mut s, 2));
                let mode = rnd_range(&mut s, 4);
                acc = uffd_mix(acc, uffd_covered(&tab, start, end, mode) as u64);
                acc = uffd_mix(acc, start ^ end ^ mode);
            }
        }
        7 => {
            for _ in 0..8 {
                let mode = rnd_range(&mut s, 8);
                let mut need = 0xdead;
                let rc = uffd_copy_need(mode, &mut need);
                acc = uffd_mix(acc, rc as u64);
                acc = uffd_mix(acc, need);
                acc = uffd_mix(acc, uffd_cont_mode_ok(mode) as u64);
                acc = uffd_mix(acc, mode);
            }
        }
        8 => {
            for _ in 0..8 {
                let marked = rnd_range(&mut s, 2) != 0;
                let present = rnd_range(&mut s, 2) != 0;
                let kind = rnd_range(&mut s, 2) as i64;
                acc = uffd_mix(acc, uffd_fill_decide(marked, present, kind) as u64);
                acc = uffd_mix(
                    acc,
                    (marked as u64) | ((present as u64) << 1) | ((kind as u64) << 2),
                );
            }
        }
        10 => {
            for _ in 0..8 {
                let mode = rnd_range(&mut s, 16);
                acc = uffd_mix(acc, uffd_move_mode_ok(mode) as u64);
                acc = uffd_mix(acc, uffd_poison_mode_ok(mode) as u64);
                acc = uffd_mix(acc, mode);
                let dp = rnd_range(&mut s, 2) != 0;
                let sp = rnd_range(&mut s, 2) != 0;
                let ah = rnd_range(&mut s, 2) != 0;
                let dz = rnd_range(&mut s, 2) != 0;
                acc = uffd_mix(acc, uffd_move_page(dp, sp, ah, dz) as u64);
                acc = uffd_mix(
                    acc,
                    (dp as u64) | ((sp as u64) << 1) | ((ah as u64) << 2) | ((dz as u64) << 3),
                );
            }
        }
        11 => {
            for _ in 0..8 {
                let a = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
                let l = 0x1000 * (1 + rnd_range(&mut s, 2));
                let old = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
                let olen = 0x1000 * (1 + rnd_range(&mut s, 2));
                let dst = 0x10000 + 0x1000 * rnd_range(&mut s, 8);
                let nlen = 0x1000 * (1 + rnd_range(&mut s, 2));
                let mut ns = 0xdead;
                let mut nl = 0xdead;
                let rc = uffd_remap_entry((a, l), (old, olen), dst, nlen, &mut ns, &mut nl);
                acc = uffd_mix(acc, rc as u64);
                acc = uffd_mix(acc, ns);
                acc = uffd_mix(acc, nl);
                acc = uffd_mix(acc, a ^ l ^ old ^ olen ^ dst ^ nlen);
                uffd_ev_msg(3, old, dst, nlen, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
                uffd_ev_msg(4, old, old.wrapping_add(olen), 0, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
            }
        }
        12 => {
            for _ in 0..8 {
                let mode = rnd_range(&mut s, 4);
                let feat = rnd_range(&mut s, 0x20000);
                let w = rnd_range(&mut s, 2) != 0;
                let pr = rnd_range(&mut s, 2) != 0;
                let mk = rnd_range(&mut s, 2) != 0;
                let ar = rnd_range(&mut s, 2) != 0;
                acc = uffd_mix(acc, uffd_fault_class(mode, feat, w, pr, mk, ar) as u64);
                acc = uffd_mix(
                    acc,
                    mode ^ feat
                        ^ ((w as u64)
                            | ((pr as u64) << 1)
                            | ((mk as u64) << 2)
                            | ((ar as u64) << 3)),
                );
                let addr = 0x5000 + rnd_range(&mut s, 0x100);
                acc = uffd_mix(acc, uffd_ev_addr(feat, addr));
                acc = uffd_mix(acc, uffd_ev_ptid(feat, 1234));
                acc = uffd_mix(acc, addr);
            }
        }
        13 => {
            rnd_table(&mut s, &mut tab);
            for o in other.iter_mut() {
                *o = UffdRange::default();
            }
            let start = 0x2000 + 0x1000 * rnd_range(&mut s, 8);
            let len = 0x1000;
            let pml4 = 0x10000;
            let mut slot: i64 = -1;
            let rc = uffd_reg_decide(&tab, &other, start, len, 2, pml4, &mut slot);
            acc = uffd_mix(acc, rc as u64);
            if rc == 0 {
                let i = slot as usize;
                tab[i].start = start;
                tab[i].len = len;
                tab[i].pml4 = pml4;
                tab[i].mode = uffd_reg_store_mode(2);
                acc = uffd_mix(acc, tab[i].mode as u64);
                let armed = tab[i].mode & UFFD_WP_ARMED != 0;
                let mut cls = uffd_fault_class(
                    tab[i].mode as u64 & 3,
                    UFFD_FEAT_WP_UNPOP,
                    true,
                    false,
                    false,
                    armed,
                );
                acc = uffd_mix(acc, cls as u64);
                cls = uffd_fault_class(
                    tab[i].mode as u64 & 3,
                    UFFD_FEAT_WP_ASYNC,
                    true,
                    false,
                    false,
                    armed,
                );
                acc = uffd_mix(acc, cls as u64);
                cls = uffd_fault_class(
                    tab[i].mode as u64 & 3,
                    UFFD_FEAT_SIGBUS | UFFD_FEAT_WP_UNPOP,
                    true,
                    false,
                    false,
                    armed,
                );
                acc = uffd_mix(acc, cls as u64);
                let dis = uffd_wp_arm(tab[i].mode, false);
                acc = uffd_mix(acc, dis as u64);
                cls = uffd_fault_class(
                    dis as u64 & 3,
                    UFFD_FEAT_WP_UNPOP,
                    true,
                    false,
                    false,
                    dis & UFFD_WP_ARMED != 0,
                );
                acc = uffd_mix(acc, cls as u64);
                let mut ns = 0u64;
                let mut nl = 0u64;
                let rrc = uffd_remap_entry(
                    (tab[i].start, tab[i].len),
                    (start, len),
                    0x9000,
                    0x1000,
                    &mut ns,
                    &mut nl,
                );
                acc = uffd_mix(acc, rrc as u64);
                acc = uffd_mix(acc, ns);
                acc = uffd_mix(acc, nl);
                uffd_ev_msg(3, start, 0x9000, 0x1000, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
                let ea = uffd_ev_addr(UFFD_FEAT_EXACT, 0x9007);
                acc = uffd_mix(acc, ea);
                acc = uffd_mix(acc, uffd_ev_ptid(UFFD_FEAT_THREAD_ID, 42));
                uffd_ev_msg(0, UFFD_PF_WRITE | UFFD_PF_WP, ea, 42, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
            } else if rc == 1 {
                let i = slot as usize;
                acc = uffd_mix(acc, tab[i].mode as u64);
            }
        }
        _ => {
            rnd_table(&mut s, &mut tab);
            for o in other.iter_mut() {
                *o = UffdRange::default();
            }
            let start = 0x1000 + 0x1000 * rnd_range(&mut s, 8);
            let len = 0x1000;
            let pml4 = 0x10000;
            let mut slot: i64 = -1;
            let rc = uffd_reg_decide(&tab, &other, start, len, 3, pml4, &mut slot);
            acc = uffd_mix(acc, rc as u64);
            if rc == 0 {
                let i = slot as usize;
                tab[i].start = start;
                tab[i].len = len;
                tab[i].pml4 = pml4;
                tab[i].mode = uffd_reg_store_mode(3);
                let mut e = 0x1000u64 | UFFD_PRESENT | UFFD_WRITE | UFFD_USER;
                e = uffd_wp_pte_set(e);
                acc = uffd_mix(acc, e);
                let inrange =
                    start >= tab[i].start && start < tab[i].start.wrapping_add(tab[i].len);
                let flags = if e & UFFD_WP != 0 && inrange {
                    UFFD_PF_WRITE | UFFD_PF_WP
                } else {
                    0
                };
                acc = uffd_mix(acc, flags);
                uffd_ev_msg(0, flags, start, 0, &mut msg);
                for &w in msg.iter() {
                    acc = uffd_mix(acc, w);
                }
                let mut need = 0u64;
                let crc = uffd_copy_need(2, &mut need);
                acc = uffd_mix(acc, crc as u64);
                acc = uffd_mix(acc, need);
                acc = uffd_mix(acc, uffd_fill_decide(true, true, 0) as u64);
                e = uffd_wp_pte_clear(e, true);
                acc = uffd_mix(acc, e);
            } else if rc == 1 {
                let i = slot as usize;
                acc = uffd_mix(acc, tab[i].mode as u64);
            }
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_checks() {
        assert_eq!(uffd_mode_ok(1), 0);
        assert_eq!(uffd_mode_ok(3), 0);
        assert_eq!(uffd_mode_ok(0), EINVAL);
        assert_eq!(uffd_mode_ok(4), EINVAL);
        assert_eq!(uffd_mode_ok(8), EINVAL);
        assert_eq!(uffd_reg_store_mode(1), 1);
        assert_eq!(uffd_reg_store_mode(2), 2 | UFFD_WP_ARMED);
        assert_eq!(uffd_reg_store_mode(3), 3 | UFFD_WP_ARMED);
        assert_eq!(uffd_wp_arm(2 | UFFD_WP_ARMED, false), 2);
        assert_eq!(uffd_wp_arm(2, true), 2 | UFFD_WP_ARMED);
        let mut out = 0xdead;
        assert_eq!(uffd_api_negotiate(0x1E9CF, &mut out), 0);
        assert_eq!(out, 0x1E9CF);
        assert_eq!(uffd_api_negotiate(0x8000, &mut out), 0);
        assert_eq!(uffd_api_negotiate(0x10, &mut out), EINVAL);
        let e = 0x1000 | UFFD_PRESENT | UFFD_WRITE | UFFD_USER;
        assert_eq!(
            uffd_wp_pte_set(e),
            0x1000 | UFFD_PRESENT | UFFD_USER | UFFD_WP
        );
        assert_eq!(uffd_wp_pte_clear(uffd_wp_pte_set(e), true), e);
        assert_eq!(
            uffd_wp_pte_clear(uffd_wp_pte_set(e), false),
            0x1000 | UFFD_PRESENT | UFFD_USER
        );
        assert_eq!(uffd_mprot_marker(uffd_wp_pte_set(e), true), 0);
        assert_eq!(uffd_mprot_marker(uffd_wp_pte_set(e), false), UFFD_WP);
        let mut msg = [0u64; 4];
        uffd_ev_msg(0, 3, 0x5000, 0, &mut msg);
        assert_eq!(msg, [0x12, 3, 0x5000, 0]);
        uffd_ev_msg(0, 3, 0x5007, 42, &mut msg);
        assert_eq!(msg, [0x12, 3, 0x5007, 42]);
        uffd_ev_msg(1, 7, 0, 0, &mut msg);
        assert_eq!(msg, [0x13, 7, 0, 0]);
        uffd_ev_msg(2, 0x4000, 0x6000, 0, &mut msg);
        assert_eq!(msg, [0x16, 0x4000, 0x6000, 0]);
        uffd_ev_msg(3, 0x4000, 0x9000, 0x2000, &mut msg);
        assert_eq!(msg, [0x14, 0x4000, 0x9000, 0x2000]);
        uffd_ev_msg(4, 0x4000, 0x5000, 0, &mut msg);
        assert_eq!(msg, [0x15, 0x4000, 0x5000, 0]);
        assert_eq!(uffd_ev_addr(0, 0x5007), 0x5000);
        assert_eq!(uffd_ev_addr(UFFD_FEAT_EXACT, 0x5007), 0x5007);
        assert_eq!(uffd_ev_ptid(0, 42), 0);
        assert_eq!(uffd_ev_ptid(UFFD_FEAT_THREAD_ID, 42), 42);
        assert_eq!(uffd_move_mode_ok(0), 0);
        assert_eq!(uffd_move_mode_ok(7), 0);
        assert_eq!(uffd_move_mode_ok(8), EINVAL);
        assert_eq!(uffd_poison_mode_ok(0), 0);
        assert_eq!(uffd_poison_mode_ok(2), EINVAL);
        assert_eq!(uffd_move_page(false, true, false, false), 0);
        assert_eq!(uffd_move_page(true, true, false, false), EEXIST);
        assert_eq!(uffd_move_page(false, true, false, true), EEXIST);
        assert_eq!(uffd_move_page(false, false, false, false), ENOENT);
        assert_eq!(uffd_move_page(false, false, true, false), 1);
        let mut ns = 0u64;
        let mut nl = 0u64;
        assert_eq!(
            uffd_remap_entry(
                (0x2000, 0x2000),
                (0x2000, 0x2000),
                0x9000,
                0x3000,
                &mut ns,
                &mut nl
            ),
            0
        );
        assert_eq!((ns, nl), (0x9000, 0x3000));
        assert_eq!(
            uffd_remap_entry(
                (0x2000, 0x4000),
                (0x3000, 0x2000),
                0x9000,
                0x2000,
                &mut ns,
                &mut nl
            ),
            0
        );
        assert_eq!((ns, nl), (0x9000, 0x2000));
        assert_eq!(
            uffd_remap_entry(
                (0x2000, 0x1000),
                (0x8000, 0x1000),
                0x9000,
                0x1000,
                &mut ns,
                &mut nl
            ),
            1
        );
        assert_eq!(uffd_fault_class(1, 0, false, false, false, false), 1);
        assert_eq!(
            uffd_fault_class(1, UFFD_FEAT_SIGBUS, false, false, false, false),
            5
        );
        assert_eq!(uffd_fault_class(3, 0, true, false, false, false), 1);
        assert_eq!(uffd_fault_class(2, 0, true, true, true, false), 2);
        assert_eq!(
            uffd_fault_class(2, UFFD_FEAT_WP_ASYNC, true, true, true, false),
            4
        );
        assert_eq!(
            uffd_fault_class(2, UFFD_FEAT_WP_UNPOP, true, false, false, true),
            3
        );
        assert_eq!(
            uffd_fault_class(2, UFFD_FEAT_WP_UNPOP, true, false, false, false),
            0
        );
        assert_eq!(uffd_fault_class(2, 0, false, false, false, true), 0);
        assert_eq!(
            uffd_fault_class(
                2,
                UFFD_FEAT_SIGBUS | UFFD_FEAT_WP_UNPOP,
                true,
                false,
                false,
                true
            ),
            5
        );
        assert_eq!(uffd_fill_decide(true, true, 0), 1);
        assert_eq!(uffd_fill_decide(false, true, 0), 0);
        assert_eq!(uffd_fill_decide(true, true, 1), 2);
        assert_eq!(uffd_fill_decide(false, false, 1), 0);
    }

    #[test]
    fn digests_match_c_reference() {
        // Values printed by selftest.c (run on the host).
        let expected: [u64; 14] = [
            3961639903086565804,
            14437500722307625707,
            5193106321208567546,
            1772490444172136340,
            4380270414674102126,
            16197848427082552338,
            14142025314954003611,
            5447002799976428127,
            4117319329004894087,
            2843979165696133832,
            11154862611280224793,
            13709627437688888655,
            12221322170184661474,
            1662297909573907628,
        ];
        for (sel, want) in expected.iter().enumerate() {
            assert_eq!(wrap_uffd(sel as i64, 0), *want, "sel {}", sel);
        }
    }
}
