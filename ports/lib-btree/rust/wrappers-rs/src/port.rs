//! lib/btree.c port — geo32 geometry (keylen=1, no_pairs=8, no_longs=8).
//! Node-pool model: indices instead of pointers; vals are small ints (>0).

pub const GEO_KEYLEN: usize = 1;
pub const GEO_NO_PAIRS: usize = 8;
pub const GEO_NO_LONGS: usize = 8;
pub const NODE_LONGS: usize = GEO_NO_LONGS + GEO_NO_PAIRS;
pub const MAX_NODES: usize = 512;

pub type Ulong = u64;

pub struct BtreeHead {
    pub node: i32, // 0 = NULL (val-0 sentinel)
    pub height: i32,
}

pub struct Pool {
    pub p: [[Ulong; NODE_LONGS]; MAX_NODES],
    pub free: Vec<i32>,
    pub alloc_fails: bool,
}

impl Pool {
    pub fn new() -> Self {
        let mut free = Vec::with_capacity(MAX_NODES);
        // index 0 reserved: val 0 is the NULL sentinel (upstream NULL ptr)
        for i in (1..MAX_NODES as i32).rev() {
            free.push(i);
        }
        Pool {
            p: [[0; NODE_LONGS]; MAX_NODES],
            free,
            alloc_fails: false,
        }
    }
    fn alloc(&mut self) -> i32 {
        if self.alloc_fails {
            return 0;
        }
        match self.free.pop() {
            Some(n) => {
                self.p[n as usize] = [0; NODE_LONGS];
                n
            }
            None => 0,
        }
    }
    fn free_node(&mut self, n: i32) {
        if n > 0 {
            self.free.push(n);
        }
    }
}

fn dec_key(key: &mut [Ulong]) {
    for i in (0..GEO_KEYLEN).rev() {
        let val = key[i];
        key[i] = val.wrapping_sub(1);
        if val != 0 {
            break;
        }
    }
}
fn bkey(pool: &Pool, node: i32, n: usize) -> [Ulong; GEO_KEYLEN] {
    let base = n * GEO_KEYLEN;
    let mut k = [0u64; GEO_KEYLEN];
    k.copy_from_slice(&pool.p[node as usize][base..base + GEO_KEYLEN]);
    k
}
fn bval(pool: &Pool, node: i32, n: usize) -> i32 {
    pool.p[node as usize][GEO_NO_LONGS + n] as i32
}
fn setkey(pool: &mut Pool, node: i32, n: usize, key: &[Ulong]) {
    let base = n * GEO_KEYLEN;
    pool.p[node as usize][base..base + GEO_KEYLEN].copy_from_slice(&key[..GEO_KEYLEN]);
}
fn setval(pool: &mut Pool, node: i32, n: usize, val: i32) {
    pool.p[node as usize][GEO_NO_LONGS + n] = val as Ulong;
}
fn clearpair(pool: &mut Pool, node: i32, n: usize) {
    let base = n * GEO_KEYLEN;
    for i in 0..GEO_KEYLEN {
        pool.p[node as usize][base + i] = 0;
    }
    pool.p[node as usize][GEO_NO_LONGS + n] = 0;
}
fn keycmp(pool: &Pool, node: i32, pos: usize, key: &[Ulong]) -> i32 {
    let k = bkey(pool, node, pos);
    for i in 0..GEO_KEYLEN {
        if k[i] < key[i] {
            return -1;
        }
        if k[i] > key[i] {
            return 1;
        }
    }
    0
}
fn keyzero(key: &[Ulong]) -> bool {
    key[..GEO_KEYLEN].iter().all(|&k| k == 0)
}
fn getpos(pool: &Pool, node: i32, key: &[Ulong]) -> usize {
    let mut i = 0;
    while i < GEO_NO_PAIRS {
        if keycmp(pool, node, i, key) <= 0 {
            break;
        }
        i += 1;
    }
    i
}
fn getfill(pool: &Pool, node: i32, start: usize) -> usize {
    let mut i = start;
    while i < GEO_NO_PAIRS {
        if bval(pool, node, i) == 0 {
            break;
        }
        i += 1;
    }
    i
}
fn find_level(pool: &mut Pool, h: &BtreeHead, key: &[Ulong], level: i32) -> i32 {
    let mut node = h.node;
    let mut height = h.height;
    while height > level {
        let mut i = 0;
        while i < GEO_NO_PAIRS {
            if keycmp(pool, node, i, key) <= 0 {
                break;
            }
            i += 1;
        }
        if i == GEO_NO_PAIRS || bval(pool, node, i) == 0 {
            i -= 1; // right-most key too large: update it
            setkey(pool, node, i, key);
        }
        node = bval(pool, node, i);
        height -= 1;
    }
    node
}
fn btree_grow(pool: &mut Pool, h: &mut BtreeHead) -> i32 {
    let node = pool.alloc();
    if node == 0 {
        return -12;
    }
    if h.node != 0 {
        let fill = getfill(pool, h.node, 0);
        let k = bkey(pool, h.node, fill - 1);
        setkey(pool, node, 0, &k);
        let old = h.node;
        setval(pool, node, 0, old);
    }
    h.node = node;
    h.height += 1;
    0
}
fn btree_shrink(pool: &mut Pool, h: &mut BtreeHead) {
    if h.height <= 1 {
        return;
    }
    let node = h.node;
    let _fill = getfill(pool, node, 0);
    h.node = bval(pool, node, 0);
    h.height -= 1;
    pool.free_node(node);
}
fn btree_insert_level(
    pool: &mut Pool,
    h: &mut BtreeHead,
    key: &[Ulong],
    val: i32,
    level: i32,
) -> i32 {
    if h.height < level {
        let err = btree_grow(pool, h);
        if err != 0 {
            return err;
        }
    }
    'retry: loop {
        let node = find_level(pool, h, key, level);
        let pos = getpos(pool, node, key);
        let fill = getfill(pool, node, pos);
        if fill == GEO_NO_PAIRS {
            let new = pool.alloc();
            if new == 0 {
                return -12;
            }
            let sep = bkey(pool, node, fill / 2 - 1);
            let err = btree_insert_level(pool, h, &sep, new, level + 1);
            if err != 0 {
                pool.free_node(new);
                return err;
            }
            let mut i = 0;
            while i < fill / 2 {
                let k = bkey(pool, node, i);
                let v = bval(pool, node, i);
                setkey(pool, new, i, &k);
                setval(pool, new, i, v);
                let k2 = bkey(pool, node, i + fill / 2);
                let v2 = bval(pool, node, i + fill / 2);
                setkey(pool, node, i, &k2);
                setval(pool, node, i, v2);
                clearpair(pool, node, i + fill / 2);
                i += 1;
            }
            if fill & 1 != 0 {
                let k = bkey(pool, node, fill - 1);
                let v = bval(pool, node, fill - 1);
                setkey(pool, node, i, &k);
                setval(pool, node, i, v);
                clearpair(pool, node, fill - 1);
            }
            continue 'retry;
        }
        let mut i = fill;
        while i > pos {
            let k = bkey(pool, node, i - 1);
            let v = bval(pool, node, i - 1);
            setkey(pool, node, i, &k);
            setval(pool, node, i, v);
            i -= 1;
        }
        setkey(pool, node, pos, key);
        setval(pool, node, pos, val);
        return 0;
    }
}
pub fn btree_insert(pool: &mut Pool, h: &mut BtreeHead, key: Ulong, val: i32) -> i32 {
    btree_insert_level(pool, h, &[key], val, 1)
}
fn btree_lookup_node(pool: &Pool, h: &BtreeHead, key: &[Ulong]) -> i32 {
    let mut height = h.height;
    let mut node = h.node;
    if height == 0 {
        return 0;
    }
    while height > 1 {
        let mut i = 0;
        while i < GEO_NO_PAIRS {
            if keycmp(pool, node, i, key) <= 0 {
                break;
            }
            i += 1;
        }
        if i == GEO_NO_PAIRS {
            return 0;
        }
        node = bval(pool, node, i);
        if node == 0 {
            return 0;
        }
        height -= 1;
    }
    node
}
pub fn btree_lookup(pool: &Pool, h: &BtreeHead, key: Ulong) -> i32 {
    let node = btree_lookup_node(pool, h, &[key]);
    if node == 0 {
        return -1;
    }
    for i in 0..GEO_NO_PAIRS {
        if keycmp(pool, node, i, &[key]) == 0 {
            return bval(pool, node, i);
        }
    }
    -1
}
pub fn btree_update(pool: &mut Pool, h: &BtreeHead, key: Ulong, val: i32) -> i32 {
    let node = btree_lookup_node(pool, h, &[key]);
    if node == 0 {
        return -2;
    }
    for i in 0..GEO_NO_PAIRS {
        if keycmp(pool, node, i, &[key]) == 0 {
            setval(pool, node, i, val);
            return 0;
        }
    }
    -2
}
pub fn btree_last(pool: &Pool, h: &BtreeHead, key: &mut [Ulong]) -> i32 {
    let mut height = h.height;
    let mut node = h.node;
    if height == 0 {
        return -1;
    }
    while height > 1 {
        node = bval(pool, node, 0);
        height -= 1;
    }
    key[..GEO_KEYLEN].copy_from_slice(&bkey(pool, node, 0));
    bval(pool, node, 0)
}
struct MergeSides {
    left: i32,
    lfill: usize,
    right: i32,
    rfill: usize,
    parent: i32,
    lpos: usize,
}
fn merge_nodes(pool: &mut Pool, h: &mut BtreeHead, level: i32, m: MergeSides) {
    let MergeSides {
        left,
        lfill,
        right,
        rfill,
        parent,
        lpos,
    } = m;
    for i in 0..rfill {
        let k = bkey(pool, right, i);
        let v = bval(pool, right, i);
        setkey(pool, left, lfill + i, &k);
        setval(pool, left, lfill + i, v);
    }
    setval(pool, parent, lpos, right);
    setval(pool, parent, lpos + 1, left);
    let pk = bkey(pool, parent, lpos);
    btree_remove_level(pool, h, &pk, level + 1);
    pool.free_node(right);
}
fn rebalance(
    pool: &mut Pool,
    h: &mut BtreeHead,
    key: &[Ulong],
    level: i32,
    child: i32,
    fill: usize,
) {
    if fill == 0 {
        btree_remove_level(pool, h, key, level + 1);
        pool.free_node(child);
        return;
    }
    let parent = find_level(pool, h, key, level + 1);
    let i = getpos(pool, parent, key);
    if i > 0 {
        let left = bval(pool, parent, i - 1);
        let no_left = getfill(pool, left, 0);
        if fill + no_left <= GEO_NO_PAIRS {
            merge_nodes(
                pool,
                h,
                level,
                MergeSides {
                    left,
                    lfill: no_left,
                    right: child,
                    rfill: fill,
                    parent,
                    lpos: i - 1,
                },
            );
            return;
        }
    }
    if i + 1 < getfill(pool, parent, i) {
        let right = bval(pool, parent, i + 1);
        let no_right = getfill(pool, right, 0);
        if fill + no_right <= GEO_NO_PAIRS {
            merge_nodes(
                pool,
                h,
                level,
                MergeSides {
                    left: child,
                    lfill: fill,
                    right,
                    rfill: no_right,
                    parent,
                    lpos: i,
                },
            );
        }
    }
}
fn btree_remove_level(pool: &mut Pool, h: &mut BtreeHead, key: &[Ulong], level: i32) -> i32 {
    if level > h.height {
        h.height = 0;
        h.node = 0;
        return -1;
    }
    let node = find_level(pool, h, key, level);
    let pos = getpos(pool, node, key);
    let fill = getfill(pool, node, pos);
    if level == 1 && keycmp(pool, node, pos, key) != 0 {
        return -1;
    }
    let ret = bval(pool, node, pos);
    for i in pos..fill.saturating_sub(1) {
        let k = bkey(pool, node, i + 1);
        let v = bval(pool, node, i + 1);
        setkey(pool, node, i, &k);
        setval(pool, node, i, v);
    }
    if fill > 0 {
        clearpair(pool, node, fill - 1);
    }
    if fill - 1 < GEO_NO_PAIRS / 2 {
        if level < h.height {
            rebalance(pool, h, key, level, node, fill - 1);
        } else if fill - 1 == 1 {
            btree_shrink(pool, h);
        }
    }
    ret
}
pub fn btree_remove(pool: &mut Pool, h: &mut BtreeHead, key: Ulong) -> i32 {
    if h.height == 0 {
        return -1;
    }
    btree_remove_level(pool, h, &[key], 1)
}
pub fn btree_get_prev(pool: &mut Pool, h: &BtreeHead, key_io: &mut [Ulong]) -> i32 {
    if keyzero(key_io) || h.height == 0 {
        return -1;
    }
    let mut key = [0u64; GEO_KEYLEN];
    key[..GEO_KEYLEN].copy_from_slice(&key_io[..GEO_KEYLEN]);
    let mut have_retry = false;
    let mut retry_key = [0u64; GEO_KEYLEN];
    'retry: loop {
        dec_key(&mut key);
        let mut node = h.node;
        let mut height = h.height;
        while height > 1 {
            let mut i = 0;
            while i < GEO_NO_PAIRS {
                if keycmp(pool, node, i, &key) <= 0 {
                    break;
                }
                i += 1;
            }
            if i == GEO_NO_PAIRS {
                break; // -> miss
            }
            let oldnode = node;
            node = bval(pool, node, i);
            if node == 0 {
                break; // -> miss
            }
            retry_key = bkey(pool, oldnode, i);
            have_retry = true;
            height -= 1;
        }
        if height <= 1 && node != 0 {
            for i in 0..GEO_NO_PAIRS {
                if keycmp(pool, node, i, &key) <= 0 {
                    if bval(pool, node, i) != 0 {
                        key_io[..GEO_KEYLEN].copy_from_slice(&bkey(pool, node, i));
                        return bval(pool, node, i);
                    }
                    break;
                }
            }
        }
        // miss
        if have_retry {
            key = retry_key;
            have_retry = false;
            continue 'retry;
        }
        return -1;
    }
}
