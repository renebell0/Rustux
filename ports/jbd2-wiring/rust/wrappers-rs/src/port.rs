//! Rust port of wrappers.c — identical decision logic + digest.
fn parse_ext_opts(data: &[u8]) -> (bool, bool) {
    let mut norecovery = false;
    if data.is_empty() {
        return (true, false);
    }
    for opt in data.split(|&c| c == b',') {
        match opt {
            b"data=ordered" | b"data=journal" | b"data=writeback" => {}
            b"norecovery" => norecovery = true,
            _ => return (false, norecovery),
        }
    }
    (true, norecovery)
}

fn recovery_needed(has_journal: bool, incompat: u32, journal_start: u32, norecovery: bool) -> bool {
    has_journal && !norecovery && (incompat & 0x4 != 0 || journal_start != 0)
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
        let (okb, norecb) = parse_ext_opts(opt);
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
        fold(
            recovery_needed(has_j, incompat, start, norec == 1) as u64,
            &mut fnv,
        );
    }
    fnv
}
