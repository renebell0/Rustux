//! Rust port of wrappers.c — identical decision logic + digest.
fn parse_ext_opts(data: &[u8]) -> (bool, bool, u32, bool) {
    let mut norecovery = false;
    let mut mode: u32 = 0x0800; // ordered default
    let mut mode_given = false;
    if data.is_empty() {
        return (true, false, mode, false);
    }
    for opt in data.split(|&c| c == b',') {
        match opt {
            b"data=ordered" => {
                mode = 0x0800;
                mode_given = true;
            }
            b"data=journal" => {
                mode = 0x0400;
                mode_given = true;
            }
            b"data=writeback" => {
                mode = 0x0c00;
                mode_given = true;
            }
            b"norecovery" => norecovery = true,
            _ => return (false, norecovery, mode, mode_given),
        }
    }
    (true, norecovery, mode, mode_given)
}

fn effective_mode(mode: u32, inode_flags: u32) -> u32 {
    if inode_flags & 0x4000 != 0 {
        0x0400
    } else {
        mode
    }
}

fn data_disposition(eff_mode: u32) -> u64 {
    match eff_mode {
        0x0400 => 0,
        0x0800 => 1,
        _ => 2,
    }
}

fn recovery_needed(has_journal: bool, incompat: u32, journal_start: u32, norecovery: bool) -> bool {
    has_journal && !norecovery && (incompat & 0x4 != 0 || journal_start != 0)
}

// run-652 decisions, mirroring wrappers.c.
fn orphan_action(
    ino: u32,
    first_ino: u32,
    inodes: u32,
    mode: u32,
    links: u32,
    beyond_eof: bool,
    eligible: bool,
) -> u64 {
    if ino < first_ino || ino > inodes {
        return 0;
    }
    if mode == 0 {
        return 3;
    }
    if links > 0 {
        return if beyond_eof { 2 } else { 3 };
    }
    if eligible { 1 } else { 2 }
}

fn gpt_entry_ok(first: u64, last: u64, fu: u64, lu: u64, total_sectors: u64) -> bool {
    last >= first && first >= fu && last <= lu && last < total_sectors
}

fn part_overlap(s: u64, c: u64, first: u64, count: u64) -> bool {
    c != 0 && first < s + c && s < first + count
}

const CORPUS: [&[u8]; 16] = [
    b"",
    b"data=ordered",
    b"data=journal",
    b"data=writeback",
    b"norecovery",
    b"data=ordered,norecovery",
    b"norecovery,data=journal",
    b"data=ordered,",
    b",data=ordered",
    b"data=foo",
    b"norecoveryy",
    b"data=ordered,data=journal",
    b"barrier=1",
    b"data=",
    b"norecovery,norecovery",
    b"data=writeback,norecovery,",
];

pub fn wrap_jbd2_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut xs = (seed as u64).wrapping_mul(2654435761) + seed2 as u64 + 1;
    let mut fnv: u64 = 1469598103934665603;
    let fold = |v: u64, fnv: &mut u64| {
        for i in 0..8 {
            *fnv ^= (v >> (i * 8)) & 0xff;
            *fnv = fnv.wrapping_mul(1099511628211);
        }
    };
    let nops = nops_i.clamp(0, 100000);
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let opt = CORPUS[(r % 16) as usize];
        let (okb, norecb, mode, mode_given) = parse_ext_opts(opt);
        let ok = okb as u64;
        let norec = norecb as i64;
        let has_j = (r >> 8) & 1 != 0;
        let incompat = ((r >> 16) & 0xff) as u32;
        let start = if (r >> 24) & 3 != 0 {
            (r >> 32) as u32
        } else {
            0
        };
        fold(ok, &mut fnv);
        fold((norec + 1) as u64, &mut fnv);
        fold(mode as u64, &mut fnv);
        fold((mode_given as i64 + 1) as u64, &mut fnv);
        fold(effective_mode(mode, (r >> 36) as u32) as u64, &mut fnv);
        fold(
            data_disposition(effective_mode(mode, (r >> 36) as u32)),
            &mut fnv,
        );
        fold(
            recovery_needed(has_j, incompat, start, norec == 1) as u64,
            &mut fnv,
        );
        let ino = ((r >> 40) % 2100) as u32;
        fold(
            orphan_action(
                ino,
                11,
                2048,
                if (r >> 12) & 3 != 0 { 0x81a4 } else { 0 },
                ((r >> 20) & 3) as u32,
                (r >> 28) & 1 != 0,
                (r >> 30) & 1 != 0,
            ),
            &mut fnv,
        );
        let first = (r >> 8) % 5000;
        let last = first + ((r >> 24) % 2000) - 500;
        fold(gpt_entry_ok(first, last, 34, 8000, 8192) as u64, &mut fnv);
        fold(
            part_overlap((r >> 16) % 4000, (r >> 32) % 2000, first, (r >> 48) % 2000) as u64,
            &mut fnv,
        );
    }
    fnv
}
