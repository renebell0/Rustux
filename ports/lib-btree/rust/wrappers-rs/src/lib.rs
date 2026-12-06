mod port;
use port::*;

static mut D: u64 = 0;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; D is a plain static u64.
    unsafe {
        D ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(D << 6)
            .wrapping_add(D >> 2)
    }
}
static mut R: u32 = 0;
fn xr() -> u32 {
    // SAFETY: single-threaded harness; R is a plain static u32.
    unsafe {
        R ^= R << 13;
        R ^= R >> 17;
        R ^= R << 5;
        R
    }
}

fn dump_tree(pool: &Pool, h: &BtreeHead) {
    mix(h.height as u32 as u64);
    mix((h.node + 2) as u32 as u64);
    if h.node == 0 {
        return;
    }
    let mut stack = vec![h.node];
    let mut l = h.height;
    while l >= 1 && !stack.is_empty() {
        let mut next = Vec::new();
        for &n in &stack {
            mix(0x9000 + n as u64);
            for &cell in pool.p[n as usize].iter() {
                mix(cell);
            }
            if l > 1 {
                for i in 0..GEO_NO_PAIRS {
                    let v = pool.p[n as usize][GEO_NO_LONGS + i] as i32;
                    if v > 0 {
                        next.push(v);
                    }
                }
            }
        }
        stack = next;
        l -= 1;
    }
}

#[no_mangle]
pub extern "C" fn wrap_btree(sel: i64, n: i64, seed: i64, failpct: i64) -> i64 {
    let mut pool = Pool::new();
    let mut h = BtreeHead { node: 0, height: 0 };
    // SAFETY: single-threaded harness; initializing plain statics.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let nn = if n < 0 { -(n % 200) } else { n % 200 };
    let mut nextval: u64 = 1;
    let mut present = [false; 66000];
    mix(sel as u64);
    mix(nn as u64);
    mix(failpct as u64);
    for i in 0..nn {
        let op = xr() % 6;
        let key: u64 = match sel {
            0 => (xr() % 200) as u64,
            1 => (i * 3) as u64,
            2 => (1000 - i) as u64,
            3 => (xr() % 64) as u64 + 0xffff0000,
            _ => (xr() % 4096) as u64,
        };
        pool.alloc_fails = failpct > 0 && ((xr() % 100) as i32) < (failpct as i32);
        match op {
            0 => {
                let v = nextval as i32;
                nextval += 1;
                if key < 66000 && present[key as usize] {
                    mix(0xb0b0); // callers never dup-insert (upstream BUG_ON)
                } else {
                    let r = btree_insert(&mut pool, &mut h, key, v);
                    if r == 0 && key < 66000 {
                        present[key as usize] = true;
                    }
                    mix(r as u32 as u64);
                    mix(key);
                    mix(v as u32 as u64);
                }
            }
            1 => {
                mix((btree_lookup(&pool, &h, key) + 2) as u32 as u64);
                mix(key);
            }
            2 => {
                let v = nextval as i32;
                nextval += 1;
                mix(btree_update(&mut pool, &h, key, v) as u32 as u64);
                mix(key);
            }
            3 => {
                let r = btree_remove(&mut pool, &mut h, key);
                if r > 0 && key < 66000 {
                    present[key as usize] = false;
                }
                mix((r + 2) as u32 as u64);
                mix(key);
            }
            4 => {
                let mut k = [0u64; 1];
                mix((btree_last(&pool, &h, &mut k) + 2) as u32 as u64);
                mix(k[0]);
            }
            _ => {
                let mut k = [key + (xr() % 17) as u64];
                mix((btree_get_prev(&mut pool, &h, &mut k) + 2) as u32 as u64);
                mix(k[0]);
            }
        }
        if i & 15 == 15 {
            dump_tree(&pool, &h);
        }
    }
    dump_tree(&pool, &h);
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}
