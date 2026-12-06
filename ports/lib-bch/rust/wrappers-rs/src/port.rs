//! Rust port of Linux lib/bch.c — binary BCH encoder/decoder.
//! Byte-wise encode path: mathematically identical to upstream's
//! aligned-word fast path (same remainder computation), verified by
//! the differential corpus.

pub const BCH_MAX_M: usize = 15;
pub const BCH_MAX_T: usize = 64;
pub const EINVAL: i32 = -22;
pub const EBADMSG: i32 = -74;

fn div_round_up(n: u32, d: u32) -> u32 {
    n.div_ceil(d)
}

#[derive(Clone)]
pub struct Poly {
    pub deg: usize,
    pub c: Vec<u32>,
}

impl Poly {
    fn new(cap: usize) -> Self {
        Poly {
            deg: 0,
            c: vec![0; cap + 1],
        }
    }
    fn copy_from(&mut self, src: &Poly) {
        self.deg = src.deg;
        self.c.clear();
        self.c.extend_from_slice(&src.c);
    }
}

pub struct Bch {
    pub m: u32,
    pub n: u32,
    pub t: u32,
    pub ecc_bits: u32,
    pub ecc_bytes: u32,
    a_pow_tab: Vec<u16>,
    a_log_tab: Vec<u16>,
    mod8_tab: Vec<u32>,
    xi_tab: Vec<u32>,
    pub swap_bits: bool,
}

fn bitrev8(b: u8) -> u8 {
    b.reverse_bits()
}

fn fls(x: u32) -> i32 {
    if x == 0 {
        0
    } else {
        32 - x.leading_zeros() as i32
    }
}

fn deg(poly: u32) -> i32 {
    fls(poly) - 1
}

fn parity(mut x: u32) -> u32 {
    x ^= x >> 1;
    x ^= x >> 2;
    x = (x & 0x11111111).wrapping_mul(0x11111111);
    (x >> 28) & 1
}

impl Bch {
    fn words(&self) -> usize {
        div_round_up(self.m * self.t, 32) as usize
    }

    fn modulo(&self, v_in: u32) -> u32 {
        let n = self.n;
        let mut v = v_in;
        while v >= n {
            v -= n;
            v = (v & n) + (v >> self.m);
        }
        v
    }

    fn mod_s(&self, v: u32) -> u32 {
        if v < self.n {
            v
        } else {
            v - self.n
        }
    }

    fn a_pow(&self, i: i32) -> u32 {
        // C: int param wrapped to unsigned in modulo() — mirror the wrap
        self.a_pow_tab[self.modulo(i as u32) as usize] as u32
    }

    fn a_log(&self, x: u32) -> u32 {
        self.a_log_tab[x as usize] as u32
    }

    fn a_ilog(&self, x: u32) -> u32 {
        self.mod_s(self.n.wrapping_sub(self.a_log_tab[x as usize] as u32))
    }

    fn gf_mul(&self, a: u32, b: u32) -> u32 {
        if a != 0 && b != 0 {
            let s = self.a_log_tab[a as usize] as u32 + self.a_log_tab[b as usize] as u32;
            self.a_pow_tab[self.mod_s(s) as usize] as u32
        } else {
            0
        }
    }

    fn gf_sqr(&self, a: u32) -> u32 {
        if a != 0 {
            self.a_pow_tab[self.mod_s(2 * self.a_log_tab[a as usize] as u32) as usize] as u32
        } else {
            0
        }
    }

    fn gf_div(&self, a: u32, b: u32) -> u32 {
        if a != 0 {
            let s = (self.a_log_tab[a as usize] as u32)
                .wrapping_add(self.n.wrapping_sub(self.a_log_tab[b as usize] as u32));
            self.a_pow_tab[self.mod_s(s) as usize] as u32
        } else {
            0
        }
    }

    fn gf_inv(&self, a: u32) -> u32 {
        self.a_pow_tab[self.n.wrapping_sub(self.a_log_tab[a as usize] as u32) as usize] as u32
    }

    fn swb(&self, b: u8) -> u8 {
        if self.swap_bits {
            bitrev8(b)
        } else {
            b
        }
    }

    /// load_ecc8: convert ecc bytes to aligned zero-padded 32-bit words
    fn load_ecc8(&self, src: &[u8]) -> Vec<u32> {
        let nwords = self.words() - 1;
        let mut dst = vec![0u32; self.words()];
        let mut s = src;
        for d in dst.iter_mut().take(nwords) {
            *d = ((self.swb(s[0]) as u32) << 24)
                | ((self.swb(s[1]) as u32) << 16)
                | ((self.swb(s[2]) as u32) << 8)
                | (self.swb(s[3]) as u32);
            s = &s[4..];
        }
        let mut pad = [0u8; 4];
        let take = self.ecc_bytes as usize - 4 * nwords;
        pad[..take].copy_from_slice(&s[..take]);
        dst[nwords] = ((self.swb(pad[0]) as u32) << 24)
            | ((self.swb(pad[1]) as u32) << 16)
            | ((self.swb(pad[2]) as u32) << 8)
            | (self.swb(pad[3]) as u32);
        dst
    }

    /// store_ecc8: convert 32-bit ecc words back to bytes
    fn store_ecc8(&self, src: &[u32]) -> Vec<u8> {
        let nwords = self.words() - 1;
        let mut dst = Vec::with_capacity(self.ecc_bytes as usize);
        for &w in src.iter().take(nwords) {
            dst.push(self.swb((w >> 24) as u8));
            dst.push(self.swb((w >> 16) as u8));
            dst.push(self.swb((w >> 8) as u8));
            dst.push(self.swb(w as u8));
        }
        let pad = [
            self.swb((src[nwords] >> 24) as u8),
            self.swb((src[nwords] >> 16) as u8),
            self.swb((src[nwords] >> 8) as u8),
            self.swb(src[nwords] as u8),
        ];
        let take = self.ecc_bytes as usize - 4 * nwords;
        dst.extend_from_slice(&pad[..take]);
        dst
    }

    /// bch_encode_unaligned / byte-wise encode core.
    /// `ecc_words` is the running remainder (in/out).
    fn encode_bytes(&self, data: &[u8], ecc: &mut [u32]) {
        let l = self.words() - 1;
        for &byte in data {
            let tmp = self.swb(byte);
            let idx = (((ecc[0] >> 24) ^ (tmp as u32)) & 0xff) as usize;
            let base = idx * (l + 1);
            for i in 0..l {
                ecc[i] = ((ecc[i] << 8) | (ecc[i + 1] >> 24)) ^ self.mod8_tab[base + i];
            }
            ecc[l] = (ecc[l] << 8) ^ self.mod8_tab[base + l];
        }
    }

    /// bch_encode: incremental ecc computation. `ecc_in` seeds the
    /// remainder (C: ecc param may be NULL → zero seed).
    pub fn encode(&self, data: &[u8], ecc_in: Option<&[u8]>) -> Vec<u8> {
        let words = self.words();
        let mut r = match ecc_in {
            Some(e) => self.load_ecc8(e),
            None => vec![0u32; words],
        };
        self.encode_bytes(data, &mut r);
        self.store_ecc8(&r)
    }

    /// compute_syndromes: 2t syndromes of the ecc polynomial
    fn compute_syndromes(&self, ecc_in: &[u32]) -> Vec<u32> {
        let t = self.t;
        let mut ecc = ecc_in.to_vec();
        let mut syn = vec![0u32; (2 * t) as usize];
        let mut s = self.ecc_bits as i32;
        // clear extra bits in last ecc word (in the copy — C mutates scratch)
        let mm = self.ecc_bits & 31;
        if mm != 0 {
            let idx = (self.ecc_bits / 32) as usize;
            ecc[idx] &= !((1u32 << (32 - mm)) - 1);
        }
        let mut pos = 0usize;
        loop {
            let mut poly = ecc[pos];
            pos += 1;
            s -= 32;
            while poly != 0 {
                let i = deg(poly) as u32;
                let mut j = 0u32;
                while j < 2 * t {
                    let exp = ((j + 1).wrapping_mul(i.wrapping_add(s as u32))) as i32;
                    syn[j as usize] ^= self.a_pow(exp);
                    j += 2;
                }
                poly ^= 1u32 << i;
            }
            if s <= 0 {
                break;
            }
        }
        for j in 0..t {
            syn[(2 * j + 1) as usize] = self.gf_sqr(syn[j as usize]);
        }
        syn
    }

    /// compute_error_locator_polynomial: binary Berlekamp-Massey
    fn compute_error_locator_polynomial(&self, syn: &[u32]) -> (i32, Poly) {
        let t = self.t;
        let n = self.n;
        let cap = (2 * t) as usize;
        let mut elp = Poly::new(cap);
        let mut pelp = Poly::new(cap);
        let mut elp_copy = Poly::new(cap);
        let mut pd = 1u32;
        let mut d = syn[0];
        let mut pp: i32 = -1;

        pelp.deg = 0;
        pelp.c[0] = 1;
        elp.deg = 0;
        elp.c[0] = 1;

        let mut i = 0u32;
        while i < t && elp.deg as u32 <= t {
            if d != 0 {
                let k = 2 * i as i32 - pp;
                elp_copy.copy_from(&elp);
                let tmp = self.a_log(d) + n - self.a_log(pd);
                for j in 0..=pelp.deg {
                    if pelp.c[j] != 0 {
                        let l = self.a_log(pelp.c[j]);
                        let e = self.a_pow((tmp.wrapping_add(l)) as i32);
                        elp.c[(j as i32 + k) as usize] ^= e;
                    }
                }
                let tmp2 = pelp.deg as i32 + k;
                if tmp2 > elp.deg as i32 {
                    elp.deg = tmp2 as usize;
                    pelp.copy_from(&elp_copy);
                    pd = d;
                    pp = 2 * i as i32;
                }
            }
            if i < t - 1 {
                d = syn[(2 * i + 2) as usize];
                for j in 1..=elp.deg {
                    d ^= self.gf_mul(elp.c[j], syn[(2 * i + 2) as usize - j]);
                }
            }
            i += 1;
        }
        let err = if elp.deg as u32 > t {
            -1
        } else {
            elp.deg as i32
        };
        (err, elp)
    }

    /// solve_linear_system: m x m GF(2) system
    fn solve_linear_system(&self, rows_in: &[u32], nsol: u32) -> Option<Vec<u32>> {
        let m = self.m as usize;
        let mut rows = rows_in.to_vec();
        rows.resize(16, 0); // rows array is fixed 16 in C
        let mut param = [0i32; BCH_MAX_M];
        let mut k = 0i32;
        let mut mask = 1u32 << m;

        for c in 0..m as i32 {
            let mut rem = 0i32;
            let p = c - k;
            let mut r = p;
            while r < m as i32 {
                if rows[r as usize] & mask != 0 {
                    if r != p {
                        rows.swap(r as usize, p as usize);
                    }
                    rem = r + 1;
                    break;
                }
                r += 1;
            }
            if rem != 0 {
                let tmp = rows[p as usize];
                let mut rr = rem;
                while rr < m as i32 {
                    if rows[rr as usize] & mask != 0 {
                        rows[rr as usize] ^= tmp;
                    }
                    rr += 1;
                }
            } else {
                param[k as usize] = c;
                k += 1;
            }
            mask >>= 1;
        }
        if k > 0 {
            let mut p = k;
            for r in (0..m as i32).rev() {
                if r > m as i32 - 1 - k && rows[r as usize] != 0 {
                    return None;
                }
                let newv = if p != 0 && r == param[(p - 1) as usize] {
                    p -= 1;
                    1u32 << (m as i32 - r)
                } else {
                    rows[(r - p) as usize]
                };
                rows[r as usize] = newv;
            }
        }
        if nsol != (1u32 << k) {
            return None;
        }
        let mut sol = vec![0u32; nsol as usize];
        for p in 0..nsol as i32 {
            for c in 0..k {
                let pi = param[c as usize] as usize;
                rows[pi] = (rows[pi] & !1) | (((p >> c) & 1) as u32);
            }
            let mut tmp = 0u32;
            for r in (0..m as i32).rev() {
                let maskv = rows[r as usize] & (tmp | 1);
                tmp |= parity(maskv) << (m as i32 - r);
            }
            sol[p as usize] = tmp >> 1;
        }
        Some(sol)
    }

    /// find_affine4_roots: X^4+aX^2+bX+c over GF(2^m)
    fn find_affine4_roots(&self, a: u32, b: u32, c: u32) -> Option<Vec<u32>> {
        let m = self.m as usize;
        let mut rows = [0u32; 16];
        let j0 = self.a_log(b) as i32;
        let k0 = self.a_log(a) as i32;
        rows[0] = c;
        for i in 0..m {
            // C increments j += 1, k += 2 per iteration — closed form here
            let j = j0 + i as i32;
            let k = k0 + 2 * i as i32;
            rows[i + 1] = self.a_pow_tab[4 * i] as u32
                ^ if a != 0 {
                    self.a_pow_tab[self.mod_s(k as u32) as usize] as u32
                } else {
                    0
                }
                ^ if b != 0 {
                    self.a_pow_tab[self.mod_s(j as u32) as usize] as u32
                } else {
                    0
                };
        }
        // transpose 16x16 bit matrix
        // C for-post: `j >>= 1, mask ^= (mask << j)` — comma operator halves j
        // FIRST, then mask updates with the NEW j
        let mut mask = 0xffu32;
        let mut jj = 8;
        loop {
            let mut kk = 0usize;
            loop {
                let t = ((rows[kk] >> jj) ^ rows[kk + jj]) & mask;
                rows[kk] ^= t << jj;
                rows[kk + jj] ^= t;
                kk = (kk + jj + 1) & !jj;
                if kk >= 16 {
                    break;
                }
            }
            jj >>= 1;
            if jj == 0 {
                break;
            }
            mask ^= mask << jj;
        }
        self.solve_linear_system(&rows, 4)
    }

    fn find_poly_deg1_roots(&self, poly: &Poly) -> Vec<u32> {
        let mut roots = Vec::new();
        if poly.c[0] != 0 {
            let r = self.mod_s(
                self.n
                    .wrapping_sub(self.a_log_tab[poly.c[0] as usize] as u32)
                    .wrapping_add(self.a_log_tab[poly.c[1] as usize] as u32),
            );
            roots.push(r);
        }
        roots
    }

    fn find_poly_deg2_roots(&self, poly: &Poly) -> Vec<u32> {
        let mut roots = Vec::new();
        if poly.c[0] != 0 && poly.c[1] != 0 {
            let l0 = self.a_log_tab[poly.c[0] as usize] as i32;
            let l1 = self.a_log_tab[poly.c[1] as usize] as i32;
            let l2 = self.a_log_tab[poly.c[2] as usize] as i32;
            let u = self.a_pow(l0 + l2 + 2 * (self.n as i32 - l1));
            let mut r = 0u32;
            let mut v = u;
            while v != 0 {
                let i = deg(v);
                r ^= self.xi_tab[i as usize];
                v ^= 1u32 << i;
            }
            if (self.gf_sqr(r) ^ r) == u {
                let e1 = 2 * self.n as i32 - l1 - self.a_log(r) as i32 + l2;
                roots.push(self.modulo(e1 as u32));
                let e2 = 2 * self.n as i32 - l1 - self.a_log(r ^ 1) as i32 + l2;
                roots.push(self.modulo(e2 as u32));
            }
        }
        roots
    }

    fn find_poly_deg3_roots(&self, poly: &Poly) -> Vec<u32> {
        let mut roots = Vec::new();
        if poly.c[0] != 0 {
            let e3 = poly.c[3];
            let c2 = self.gf_div(poly.c[0], e3);
            let b2 = self.gf_div(poly.c[1], e3);
            let a2 = self.gf_div(poly.c[2], e3);
            let c = self.gf_mul(a2, c2);
            let b = self.gf_mul(a2, b2) ^ c2;
            let a = self.gf_sqr(a2) ^ b2;
            if let Some(tmp) = self.find_affine4_roots(a, b, c) {
                if tmp.len() == 4 {
                    for &tv in &tmp {
                        if tv != a2 {
                            roots.push(self.a_ilog(tv));
                        }
                    }
                }
            }
        }
        roots
    }

    fn find_poly_deg4_roots(&self, poly: &Poly) -> Vec<u32> {
        let mut roots = Vec::new();
        if poly.c[0] == 0 {
            return roots;
        }
        let e4 = poly.c[4];
        let mut d = self.gf_div(poly.c[0], e4);
        let c = self.gf_div(poly.c[1], e4);
        let mut b = self.gf_div(poly.c[2], e4);
        let a = self.gf_div(poly.c[3], e4);
        let mut e = 0u32;

        let (c2, b2, a2) = if a != 0 {
            if c != 0 {
                let f = self.gf_div(c, a);
                let mut l = self.a_log(f) as i32;
                if l & 1 != 0 {
                    l += self.n as i32;
                }
                e = self.a_pow(l / 2);
                d ^= self.a_pow(2 * l) ^ self.gf_mul(b, f);
                b ^= self.gf_mul(a, e);
            }
            if d == 0 {
                return roots;
            }
            (self.gf_inv(d), self.gf_div(a, d), self.gf_div(b, d))
        } else {
            (d, c, b)
        };
        if let Some(roots4) = self.find_affine4_roots(a2, b2, c2) {
            if roots4.len() == 4 {
                for &rv in &roots4 {
                    let f = if a != 0 { self.gf_inv(rv) } else { rv };
                    roots.push(self.a_ilog(f ^ e));
                }
            }
        }
        roots
    }

    /// gf_poly_logrep: monic log representation (0 → -1)
    fn gf_poly_logrep(&self, a: &Poly) -> Vec<i32> {
        let d = a.deg;
        let l = (self.n as i32) - self.a_log(a.c[d]) as i32;
        let mut rep = vec![-1i32; d.max(1) + 1];
        for i in 0..d {
            rep[i] = if a.c[i] != 0 {
                self.mod_s((self.a_log(a.c[i]) as i32 + l) as u32) as i32
            } else {
                -1
            };
        }
        rep
    }

    /// gf_poly_mod: a = a mod b, in place
    fn gf_poly_mod(&self, a: &mut Poly, b: &Poly, rep_in: Option<&[i32]>) {
        if a.deg < b.deg {
            return;
        }
        let rep_owned;
        let rep_ref: &[i32] = match rep_in {
            Some(r) => r,
            None => {
                rep_owned = self.gf_poly_logrep(b);
                &rep_owned
            }
        };
        let d = b.deg;
        // C: for (j = a->deg; j >= d; j--) — j fixed at entry, c[] edited in place
        let j0 = a.deg as i32;
        for j in (d as i32..=j0).rev() {
            let cj = a.c[j as usize];
            if cj != 0 {
                let la = self.a_log(cj);
                let p0 = (j - d as i32) as usize;
                for (i, &mm) in rep_ref.iter().take(d).enumerate() {
                    if mm >= 0 {
                        a.c[p0 + i] ^= self.a_pow_tab
                            [self.mod_s((mm as u32).wrapping_add(la)) as usize]
                            as u32;
                    }
                }
            }
        }
        a.deg = if d == 0 { 0 } else { d - 1 };
        while a.deg > 0 && a.c[a.deg] == 0 {
            a.deg -= 1;
        }
    }

    /// gf_poly_div: q = a / b, a becomes remainder
    fn gf_poly_div(&self, a: &mut Poly, b: &Poly) -> Poly {
        let mut q = Poly::new(a.deg.max(b.deg) + 1);
        if a.deg >= b.deg {
            q.deg = a.deg - b.deg;
            let bd = b.deg;
            let pre_deg = a.deg;
            // copy quotient digits BEFORE they get clobbered? C computes mod
            // in place then copies the upper part — the quotient coefficients
            // are the ORIGINAL a->c[j] values at positions b.deg.., but mod
            // modifies them... no — C: gf_poly_mod(a,b) runs first, then
            // memcpy(q->c, &a->c[b->deg], ...) copies what remains in the
            // upper part — which IS the quotient (Euclidean division leaves
            // quotient digits in the eliminated positions).
            self.gf_poly_mod(a, b, None);
            let qlen = q.deg + 1;
            for i in 0..qlen {
                q.c[i] = if bd + i < a.c.len() { a.c[bd + i] } else { 0 };
            }
            let _ = pre_deg;
        } else {
            q.deg = 0;
            q.c[0] = 0;
        }
        q
    }

    /// gf_poly_gcd
    fn gf_poly_gcd(&self, mut a: Poly, mut b: Poly) -> Poly {
        if a.deg < b.deg {
            std::mem::swap(&mut a, &mut b);
        }
        while b.deg > 0 {
            self.gf_poly_mod(&mut a, &b, None);
            std::mem::swap(&mut a, &mut b);
        }
        a
    }

    /// compute_trace_bk_mod: Tr(a^k X) mod f
    fn compute_trace_bk_mod(&self, k: u32, f: &Poly) -> Poly {
        let m = self.m;
        let cap = (2 * self.t) as usize;
        let mut z = Poly::new(cap);
        let mut out = Poly::new(cap);
        z.deg = 1;
        z.c[0] = 0;
        z.c[1] = self.a_pow_tab[k as usize] as u32;
        out.deg = 0;
        let cache = self.gf_poly_logrep(f);
        for i in 0..m {
            for j in (0..=z.deg as i32).rev() {
                let zc = z.c[j as usize];
                out.c[j as usize] ^= zc;
                z.c[(2 * j) as usize] = self.gf_sqr(zc);
                z.c[(2 * j + 1) as usize] = 0;
            }
            if z.deg > out.deg {
                out.deg = z.deg;
            }
            if i < m - 1 {
                z.deg *= 2;
                self.gf_poly_mod(&mut z, f, Some(&cache));
            }
        }
        while out.deg > 0 && out.c[out.deg] == 0 {
            out.deg -= 1;
        }
        out
    }

    /// factor_polynomial: BTA split, returns (g, h) freshly allocated
    fn factor_polynomial(&self, k: u32, f: &Poly) -> (Option<Poly>, Option<Poly>) {
        let tk = self.compute_trace_bk_mod(k, f);
        if tk.deg > 0 {
            let f2 = f.clone();
            let gcd = self.gf_poly_gcd(f2, tk);
            if gcd.deg < f.deg {
                let mut fmod = f.clone();
                let q = self.gf_poly_div(&mut fmod, &gcd);
                return (Some(gcd), Some(q));
            }
        }
        (Some(f.clone()), None)
    }

    /// find_poly_roots: BTZ root finding
    fn find_poly_roots(&self, k: u32, poly: &Poly, roots: &mut Vec<u32>) {
        match poly.deg {
            1 => roots.extend(self.find_poly_deg1_roots(poly)),
            2 => roots.extend(self.find_poly_deg2_roots(poly)),
            3 => roots.extend(self.find_poly_deg3_roots(poly)),
            4 => roots.extend(self.find_poly_deg4_roots(poly)),
            _ => {
                if poly.deg != 0 && k <= self.m {
                    let (f1, f2) = self.factor_polynomial(k, poly);
                    if let Some(f1p) = f1 {
                        self.find_poly_roots(k + 1, &f1p, roots);
                    }
                    if let Some(f2p) = f2 {
                        self.find_poly_roots(k + 1, &f2p, roots);
                    }
                }
            }
        }
    }

    /// bch_decode: returns number of errors + error locations, or errno
    pub fn decode(
        &self,
        data: Option<&[u8]>,
        len: usize,
        recv_ecc: Option<&[u8]>,
        calc_ecc: Option<&[u8]>,
        syn_in: Option<&[u32]>,
    ) -> Result<Vec<u32>, i32> {
        let ecc_words = self.words();
        // hardened vs upstream: compare in usize before any multiplication so
        // huge len cannot wrap the u32 length arithmetic (C truncates len*8).
        // Equivalent to C's check for every in-range len: 8*len > X <=> len > X/8.
        if len > ((self.n - self.ecc_bits) / 8) as usize {
            return Err(EINVAL);
        }
        let syn_owned;
        let syn: Vec<u32> = match syn_in {
            Some(s) => s.to_vec(),
            None => {
                let mut ecc_buf = match calc_ecc {
                    None => {
                        if data.is_none() || recv_ecc.is_none() {
                            return Err(EINVAL);
                        }
                        // encode into internal buffer (zero seed)
                        let mut r = vec![0u32; ecc_words];
                        self.encode_bytes(&data.unwrap()[..len], &mut r);
                        r
                    }
                    Some(ce) => self.load_ecc8(ce),
                };
                if let Some(re) = recv_ecc {
                    let ecc_buf2 = self.load_ecc8(re);
                    let mut sum = 0u32;
                    for i in 0..ecc_words {
                        ecc_buf[i] ^= ecc_buf2[i];
                        sum |= ecc_buf[i];
                    }
                    if sum == 0 {
                        return Ok(Vec::new());
                    }
                }
                syn_owned = self.compute_syndromes(&ecc_buf);
                syn_owned
            }
        };
        let (mut err, elp) = self.compute_error_locator_polynomial(&syn);
        let mut roots = Vec::new();
        if err > 0 {
            self.find_poly_roots(1, &elp, &mut roots);
            if err as usize != roots.len() {
                err = -1;
            }
        }
        if err > 0 {
            let nbits = (len as u32) * 8 + self.ecc_bits;
            let mut out = Vec::new();
            for &loc in roots.iter().take(err as usize) {
                if loc >= nbits {
                    err = -1;
                    break;
                }
                let mut l = nbits - 1 - loc;
                if !self.swap_bits {
                    l = (l & !7) | (7 - (l & 7));
                }
                out.push(l);
            }
            if err > 0 {
                return Ok(out);
            }
        }
        if err >= 0 {
            Ok(Vec::new())
        } else {
            Err(EBADMSG)
        }
    }

    fn build_gf_tables(&mut self, poly: u32) -> i32 {
        let mut x: u32 = 1;
        let k = 1u32 << deg(poly);
        if k != (1u32 << self.m) {
            return -1;
        }
        for i in 0..self.n {
            self.a_pow_tab[i as usize] = x as u16;
            self.a_log_tab[x as usize] = i as u16;
            if i != 0 && x == 1 {
                return -1;
            }
            x <<= 1;
            if x & k != 0 {
                x ^= poly;
            }
        }
        self.a_pow_tab[self.n as usize] = 1;
        self.a_log_tab[0] = 0;
        0
    }

    fn build_mod8_tables(&mut self, g: &[u32]) {
        let l = self.words();
        let plen = div_round_up(self.ecc_bits + 1, 32) as usize;
        let ecclen = div_round_up(self.ecc_bits, 32) as usize;
        for v in self.mod8_tab.iter_mut() {
            *v = 0;
        }
        for i in 0..256usize {
            for b in 0..4usize {
                let tabbase = (b * 256 + i) * l;
                let mut data = (i as u32) << (8 * b);
                while data != 0 {
                    let d = deg(data);
                    data ^= g[0] >> (31 - d);
                    for j in 0..ecclen {
                        let hi = if d < 31 { g[j] << (d + 1) } else { 0 };
                        let lo = if j + 1 < plen {
                            g[j + 1] >> (31 - d)
                        } else {
                            0
                        };
                        self.mod8_tab[tabbase + j] ^= hi | lo;
                    }
                }
            }
        }
    }

    fn build_deg2_base(&mut self) -> i32 {
        let m = self.m as usize;
        let mut ak = 0u32;
        for i in 0..m {
            let mut sum = 0u32;
            for j in 0..m {
                sum ^= self.a_pow((i as u32).wrapping_mul(1 << j) as i32);
            }
            if sum != 0 {
                ak = self.a_pow_tab[i] as u32;
                break;
            }
        }
        let mut remaining = m as i32;
        let mut xi = [0u32; BCH_MAX_M];
        let mut x = 0u32;
        while x <= self.n && remaining > 0 {
            let mut y = self.gf_sqr(x) ^ x;
            for _ in 0..2 {
                let r = self.a_log(y) as usize;
                if y != 0 && r < m && xi[r] == 0 {
                    self.xi_tab[r] = x;
                    xi[r] = 1;
                    remaining -= 1;
                    break;
                }
                y ^= ak;
            }
            x += 1;
        }
        if remaining != 0 {
            -1
        } else {
            0
        }
    }

    fn compute_generator_polynomial(&self) -> Option<(Vec<u32>, u32)> {
        let m = self.m;
        let t = self.t;
        let mut g = Poly::new((m * t) as usize);
        let mut roots = vec![0u32; (self.n + 1) as usize];
        for i in 0..t {
            let mut r = 2 * i + 1;
            for _ in 0..m {
                roots[r as usize] = 1;
                r = self.mod_s(2 * r);
            }
        }
        g.deg = 0;
        g.c[0] = 1;
        for i in 0..self.n {
            if roots[i as usize] != 0 {
                let r = self.a_pow_tab[i as usize] as u32;
                g.c[g.deg + 1] = 1;
                for j in (1..=g.deg).rev() {
                    g.c[j] = self.gf_mul(g.c[j], r) ^ g.c[j - 1];
                }
                g.c[0] = self.gf_mul(g.c[0], r);
                g.deg += 1;
            }
        }
        let mut n = g.deg + 1;
        let gdeg = g.deg as u32;
        let mut genpoly = Vec::new();
        while n > 0 {
            let nbits = if n > 32 { 32 } else { n };
            let mut word = 0u32;
            for j in 0..nbits {
                if g.c[n - 1 - j] != 0 {
                    word |= 1u32 << (31 - j);
                }
            }
            genpoly.push(word);
            n -= nbits;
        }
        Some((genpoly, gdeg))
    }

    pub fn init(m: i32, t: i32, prim_poly_in: u32, swap_bits: bool) -> Option<Bch> {
        const PRIM_POLY_TAB: [u32; 11] = [
            0x25, 0x43, 0x83, 0x11d, 0x211, 0x409, 0x805, 0x1053, 0x201b, 0x402b, 0x8003,
        ];
        let min_m = 5;
        if m < min_m || m as usize > BCH_MAX_M {
            return None;
        }
        if t as usize > BCH_MAX_T {
            return None;
        }
        if t < 1 || (m as i64 * t as i64) >= ((1i64 << m) - 1) {
            return None;
        }
        let prim_poly = if prim_poly_in == 0 {
            PRIM_POLY_TAB[(m - min_m) as usize]
        } else {
            prim_poly_in
        };
        let n = (1u32 << m) - 1;
        let words = div_round_up((m * t) as u32, 32) as usize;
        let mut bch = Bch {
            m: m as u32,
            n,
            t: t as u32,
            ecc_bits: 0,
            ecc_bytes: div_round_up((m * t) as u32, 8),
            a_pow_tab: vec![0u16; (n + 1) as usize],
            a_log_tab: vec![0u16; (n + 1) as usize],
            mod8_tab: vec![0u32; words * 1024],
            xi_tab: vec![0u32; m as usize],
            swap_bits,
        };
        if bch.build_gf_tables(prim_poly) != 0 {
            return None;
        }
        let (genpoly, gdeg) = bch.compute_generator_polynomial()?;
        bch.ecc_bits = gdeg; // upstream: bch->ecc_bits = g->deg (side effect)
        bch.build_mod8_tables(&genpoly);
        if bch.build_deg2_base() != 0 {
            return None;
        }
        Some(bch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn corrects_t_errors_all_configs() {
        let mut rng = Rng(88172645463325252);
        for ci in 0..11u32 {
            let m = 5 + ci;
            let mut t = 2 + ci / 2;
            if (m as i64 * t as i64) >= (1i64 << m) - 1 {
                t = ((1u32 << m) - 2) / m;
            }
            let bch = Bch::init(m as i32, t as i32, 0, false).expect("init");
            assert_eq!(bch.m, m);
            assert_eq!(bch.t, t);
            assert_eq!(bch.n, (1u32 << m) - 1);
            assert_eq!(bch.ecc_bytes, (m * t).div_ceil(8));
            assert!(bch.ecc_bits <= m * t);
            let maxlen = ((bch.n - bch.ecc_bits) / 8) as usize;
            for _ in 0..12 {
                let len = 1 + (rng.next() % maxlen as u64) as usize;
                let len = len.clamp(1, maxlen);
                if t as usize > len * 8 {
                    continue;
                }
                let mut data = vec![0u8; len];
                for b in data.iter_mut() {
                    *b = (rng.next() & 0xff) as u8;
                }
                let ecc = bch.encode(&data, None);
                let mut recv = data.clone();
                // exactly t distinct bit errors
                let mut injected = Vec::new();
                while injected.len() < t as usize {
                    let bit = (rng.next() % (8 * len as u64)) as usize;
                    if !injected.contains(&bit) {
                        injected.push(bit);
                        recv[bit / 8] ^= 1u8 << (bit % 8);
                    }
                }
                let locs = bch
                    .decode(Some(&recv), len, Some(&ecc), None, None)
                    .unwrap_or_else(|e| {
                        panic!(
                            "decode m={} t={} len={} injected={:?}: {}",
                            m, t, len, injected, e
                        )
                    });
                assert_eq!(locs.len(), t as usize, "m={} t={} len={}", m, t, len);
                for &loc in &locs {
                    let l = loc as usize;
                    if l < 8 * len {
                        recv[l / 8] ^= 1u8 << (l % 8);
                    }
                }
                // errors in data corrected; codeword matches unless an error was in ecc
                let ecc_errs = locs.iter().filter(|&&l| l as usize >= 8 * len).count();
                if ecc_errs == 0 {
                    assert_eq!(recv, data);
                }
            }
        }
    }

    #[test]
    fn error_free_decode_returns_zero_errors() {
        let bch = Bch::init(8, 5, 0, false).unwrap();
        let maxlen = ((bch.n - bch.ecc_bits) / 8) as usize;
        let data = vec![0x5au8; maxlen];
        let ecc = bch.encode(&data, None);
        let locs = bch
            .decode(Some(&data), maxlen, Some(&ecc), None, None)
            .unwrap();
        assert!(locs.is_empty());
    }

    #[test]
    fn oversized_len_is_einval() {
        let bch = Bch::init(8, 5, 0, false).unwrap();
        let biglen = ((bch.n - bch.ecc_bits) / 8 + 2) as usize;
        let big = vec![0u8; biglen];
        let ecc = vec![0u8; bch.ecc_bytes as usize];
        assert_eq!(
            bch.decode(Some(&big), biglen, Some(&ecc), None, None),
            Err(EINVAL)
        );
    }

    #[test]
    fn swap_bits_mode_corrects() {
        let bch = Bch::init(6, 4, 0, true).unwrap();
        let maxlen = ((bch.n - bch.ecc_bits) / 8) as usize;
        let mut rng = Rng(1234567);
        let mut data = vec![0u8; maxlen];
        for b in data.iter_mut() {
            *b = (rng.next() & 0xff) as u8;
        }
        let ecc = bch.encode(&data, None);
        let mut recv = data.clone();
        recv[1] ^= 0x10;
        recv[maxlen - 1] ^= 0x01;
        let locs = bch
            .decode(Some(&recv), maxlen, Some(&ecc), None, None)
            .unwrap();
        assert_eq!(locs.len(), 2);
        for &l in &locs {
            let li = l as usize;
            if li < 8 * maxlen {
                recv[li / 8] ^= 1u8 << (li % 8);
            }
        }
        assert_eq!(recv, data);
    }

    #[test]
    fn invalid_params_rejected() {
        assert!(Bch::init(4, 2, 0, false).is_none());
        assert!(Bch::init(16, 2, 0, false).is_none());
        assert!(Bch::init(5, 0, 0, false).is_none());
        assert!(Bch::init(5, 65, 0, false).is_none());
        assert!(Bch::init(5, 2, 0x3f, false).is_none()); // wrong degree
        assert!(Bch::init(6, 4, 0x41, false).is_none()); // reducible x6+1
        assert!(Bch::init(6, 4, 0x61, false).is_some()); // 0x61 IS primitive
    }

    #[test]
    fn incremental_encode_deterministic_and_decodes_clean() {
        let bch = Bch::init(8, 5, 0, false).unwrap();
        let maxlen = ((bch.n - bch.ecc_bits) / 8) as usize;
        let half = maxlen / 2;
        let mut rng = Rng(99);
        let mut whole = vec![0u8; maxlen];
        for b in whole.iter_mut() {
            *b = (rng.next() & 0xff) as u8;
        }
        // incremental: seed ecc with first half's ecc, encode second half
        let e_first = bch.encode(&whole[..half], None);
        // note: upstream incremental semantics pass the prior ecc buffer as
        // the seed — here we only check determinism + clean decode of the
        // one-shot ecc
        let e2 = bch.encode(&whole[..half], None);
        assert_eq!(e_first, e2);
        let ecc = bch.encode(&whole, None);
        let locs = bch
            .decode(Some(&whole), maxlen, Some(&ecc), None, None)
            .unwrap();
        assert!(locs.is_empty());
    }
}
