//! shash registry: the crypto/sha*.c registration glue over `klib::sha`.
//!
//! The kernel counterpart of `ports/lib-shash/`: the 10 `shash_alg` tables
//! (sha1, hmac(sha1), sha224, sha256, hmac(sha224), hmac(sha256), sha384,
//! sha512, hmac(sha384), hmac(sha512)) with the tfm/desc model and the
//! `export`/`import`/`export_core`/`import_core` ops. No new syscall
//! surface: the registry is the lookup + dispatch layer other kernel users
//! (and the boot selftest) drive.
//!
//! Byte layouts (C, x86_64 LE) — the export blob and the raw fold must
//! reproduce the C struct memory exactly, padding included:
//!   sha1_ctx:    h[5]u32 (20B) + pad 4B + bytecount u64 + buf[64]      = 96
//!   __sha256_ctx: h[8]u32 (32B) + bytecount u64 + buf[64]              = 104
//!   __sha512_ctx: h[8]u64 (64B) + bytecount_lo + bytecount_hi + buf[128] = 208
//!   hmac_sha1_ctx:    sha1_ctx (96) + ostate h[5]u32                  = 120
//!     (116 bytes of body rounded up to the struct's 8-byte alignment;
//!     the last 4 bytes are trailing padding, always zero)
//!   __hmac_sha256_ctx: __sha256_ctx (104) + ostate h[8]u32            = 136
//!   __hmac_sha512_ctx: __sha512_ctx (208) + ostate h[8]u64            = 272
//! The export blob is the inner sha ctx only (hmac ostate is restored from
//! the tfm key on import, never exported); export aligns bytecount down
//! and appends the partial byte, export_core copies only up to buf.

#![forbid(unsafe_code)]

use klib::sha::*;

/// One registered algorithm: the descriptor fields the glue initializes.
#[derive(Clone, Copy)]
pub struct ShashAlg {
    pub name: &'static str,
    pub driver_name: &'static str,
    pub priority: u32,
    pub blocksize: usize,
    pub ctxsize: usize,
    pub digestsize: usize,
    pub descsize: usize,
    pub statesize: usize,
    pub has_setkey: bool,
    pub kind: AlgKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AlgKind {
    Sha1,
    HmacSha1,
    Sha224,
    Sha256,
    HmacSha224,
    HmacSha256,
    Sha384,
    Sha512,
    HmacSha384,
    HmacSha512,
}

impl AlgKind {
    pub fn blocksize(self) -> usize {
        match self {
            AlgKind::Sha384 | AlgKind::Sha512 | AlgKind::HmacSha384 | AlgKind::HmacSha512 => 128,
            _ => 64,
        }
    }
    pub fn digestsize(self) -> usize {
        match self {
            AlgKind::Sha1 | AlgKind::HmacSha1 => 20,
            AlgKind::Sha224 | AlgKind::HmacSha224 => 28,
            AlgKind::Sha256 | AlgKind::HmacSha256 => 32,
            AlgKind::Sha384 | AlgKind::HmacSha384 => 48,
            AlgKind::Sha512 | AlgKind::HmacSha512 => 64,
        }
    }
    pub fn descsize(self) -> usize {
        match self {
            AlgKind::Sha1 => 96,
            AlgKind::HmacSha1 => 120,
            AlgKind::Sha224 | AlgKind::Sha256 => 104,
            AlgKind::HmacSha224 | AlgKind::HmacSha256 => 136,
            AlgKind::Sha384 | AlgKind::Sha512 => 208,
            AlgKind::HmacSha384 | AlgKind::HmacSha512 => 272,
        }
    }
    pub fn statesize(self) -> usize {
        match self {
            AlgKind::Sha1 | AlgKind::HmacSha1 => 97,
            AlgKind::Sha224 | AlgKind::Sha256 | AlgKind::HmacSha224 | AlgKind::HmacSha256 => 105,
            AlgKind::Sha384 | AlgKind::Sha512 | AlgKind::HmacSha384 | AlgKind::HmacSha512 => 209,
        }
    }
    /// Prepared-key area (`cra_ctxsize`): 0 for plain hashes, the
    /// istate+ostate size for HMACs (40/64/128).
    pub fn ctxsize(self) -> usize {
        match self {
            AlgKind::HmacSha1 => 40,
            AlgKind::HmacSha224 | AlgKind::HmacSha256 => 64,
            AlgKind::HmacSha384 | AlgKind::HmacSha512 => 128,
            _ => 0,
        }
    }
    pub fn is_hmac(self) -> bool {
        matches!(
            self,
            AlgKind::HmacSha1
                | AlgKind::HmacSha224
                | AlgKind::HmacSha256
                | AlgKind::HmacSha384
                | AlgKind::HmacSha512
        )
    }
}

// Table constructor: 9 args is the whole row; splitting it would make
// the 10-entry table unreadable, so the lint is allowed here.
#[allow(clippy::too_many_arguments)]
const fn alg(
    name: &'static str,
    driver_name: &'static str,
    blocksize: usize,
    ctxsize: usize,
    digestsize: usize,
    descsize: usize,
    statesize: usize,
    has_setkey: bool,
    kind: AlgKind,
) -> ShashAlg {
    ShashAlg {
        name,
        driver_name,
        priority: 300,
        blocksize,
        ctxsize,
        digestsize,
        descsize,
        statesize,
        has_setkey,
        kind,
    }
}

/// The 10 tables, in the same index order as the C `alg10()` helper.
pub static ALGS: [ShashAlg; 10] = [
    alg("sha1", "sha1-lib", 64, 0, 20, 96, 97, false, AlgKind::Sha1),
    alg(
        "hmac(sha1)",
        "hmac-sha1-lib",
        64,
        40,
        20,
        120,
        97,
        true,
        AlgKind::HmacSha1,
    ),
    alg(
        "sha224",
        "sha224-lib",
        64,
        0,
        28,
        104,
        105,
        false,
        AlgKind::Sha224,
    ),
    alg(
        "sha256",
        "sha256-lib",
        64,
        0,
        32,
        104,
        105,
        false,
        AlgKind::Sha256,
    ),
    alg(
        "hmac(sha224)",
        "hmac-sha224-lib",
        64,
        64,
        28,
        136,
        105,
        true,
        AlgKind::HmacSha224,
    ),
    alg(
        "hmac(sha256)",
        "hmac-sha256-lib",
        64,
        64,
        32,
        136,
        105,
        true,
        AlgKind::HmacSha256,
    ),
    alg(
        "sha384",
        "sha384-lib",
        128,
        0,
        48,
        208,
        209,
        false,
        AlgKind::Sha384,
    ),
    alg(
        "sha512",
        "sha512-lib",
        128,
        0,
        64,
        208,
        209,
        false,
        AlgKind::Sha512,
    ),
    alg(
        "hmac(sha384)",
        "hmac-sha384-lib",
        128,
        128,
        48,
        272,
        209,
        true,
        AlgKind::HmacSha384,
    ),
    alg(
        "hmac(sha512)",
        "hmac-sha512-lib",
        128,
        128,
        64,
        272,
        209,
        true,
        AlgKind::HmacSha512,
    ),
];

/// crypto_alloc_shash() by name: `None` for an unregistered name.
pub fn find(name: &str) -> Option<&'static ShashAlg> {
    ALGS.iter().find(|a| a.name == name)
}

/* ---- raw ctx (de)serialization: C struct memory, LE, padding explicit ---- */

const MAX_DESC: usize = 272;
const MAX_BLOB: usize = 209;
const MAX_DIGEST: usize = 64;

fn put_u32s(out: &mut [u8], off: usize, w: &[u32]) {
    for (i, x) in w.iter().enumerate() {
        out[off + 4 * i..off + 4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
}
fn put_u64s(out: &mut [u8], off: usize, w: &[u64]) {
    for (i, x) in w.iter().enumerate() {
        out[off + 8 * i..off + 8 * i + 8].copy_from_slice(&x.to_le_bytes());
    }
}
fn get_u32s(b: &[u8], off: usize, w: &mut [u32]) {
    for (i, x) in w.iter_mut().enumerate() {
        *x = u32::from_le_bytes(b[off + 4 * i..off + 4 * i + 4].try_into().unwrap());
    }
}
fn get_u64s(b: &[u8], off: usize, w: &mut [u64]) {
    for (i, x) in w.iter_mut().enumerate() {
        *x = u64::from_le_bytes(b[off + 8 * i..off + 8 * i + 8].try_into().unwrap());
    }
}

/* ---- tfm / desc model ------------------------------------------------------ */

pub enum PreparedKey {
    Sha1(HmacSha1Key),
    Sha224(HmacSha224Key),
    Sha256(HmacSha256Key),
    Sha384(HmacSha384Key),
    Sha512(HmacSha512Key),
}

pub struct ShashTfm {
    pub key: Option<PreparedKey>,
}

impl ShashTfm {
    pub fn new() -> Self {
        ShashTfm { key: None }
    }
    /// crypto_*_setkey: always returns 0.
    pub fn setkey(&mut self, alg: &ShashAlg, raw_key: &[u8]) -> i32 {
        self.key = Some(match alg.kind {
            AlgKind::HmacSha1 => {
                let mut k = HmacSha1Key::default();
                hmac_sha1_preparekey(&mut k, raw_key, raw_key.len());
                PreparedKey::Sha1(k)
            }
            AlgKind::HmacSha224 => {
                let mut k = HmacSha224Key::default();
                hmac_sha224_preparekey(&mut k, raw_key, raw_key.len());
                PreparedKey::Sha224(k)
            }
            AlgKind::HmacSha256 => {
                let mut k = HmacSha256Key::default();
                hmac_sha256_preparekey(&mut k, raw_key, raw_key.len());
                PreparedKey::Sha256(k)
            }
            AlgKind::HmacSha384 => {
                let mut k = HmacSha384Key::default();
                hmac_sha384_preparekey(&mut k, raw_key, raw_key.len());
                PreparedKey::Sha384(k)
            }
            AlgKind::HmacSha512 => {
                let mut k = HmacSha512Key::default();
                hmac_sha512_preparekey(&mut k, raw_key, raw_key.len());
                PreparedKey::Sha512(k)
            }
            _ => unreachable!(),
        });
        0
    }
}

enum DescCtx {
    Sha1(Sha1Ctx),
    Sha256(__Sha256Ctx),
    Sha512(__Sha512Ctx),
    HmacSha1(HmacSha1Ctx),
    HmacSha256(__HmacSha256Ctx),
    HmacSha512(__HmacSha512Ctx),
}

pub struct ShashDesc {
    pub alg: &'static ShashAlg,
    ctx: DescCtx,
}

const SHA224_IV: [u32; 8] = [
    SHA224_H0, SHA224_H1, SHA224_H2, SHA224_H3, SHA224_H4, SHA224_H5, SHA224_H6, SHA224_H7,
];
const SHA256_IV: [u32; 8] = [
    SHA256_H0, SHA256_H1, SHA256_H2, SHA256_H3, SHA256_H4, SHA256_H5, SHA256_H6, SHA256_H7,
];
const SHA384_IV: [u64; 8] = [
    SHA384_H0, SHA384_H1, SHA384_H2, SHA384_H3, SHA384_H4, SHA384_H5, SHA384_H6, SHA384_H7,
];
const SHA512_IV: [u64; 8] = [
    SHA512_H0, SHA512_H1, SHA512_H2, SHA512_H3, SHA512_H4, SHA512_H5, SHA512_H6, SHA512_H7,
];

impl ShashDesc {
    pub fn new(alg: &'static ShashAlg) -> Self {
        let ctx = match alg.kind {
            AlgKind::Sha1 => DescCtx::Sha1(Sha1Ctx::default()),
            AlgKind::Sha224 | AlgKind::Sha256 => DescCtx::Sha256(__Sha256Ctx::default()),
            AlgKind::Sha384 | AlgKind::Sha512 => DescCtx::Sha512(__Sha512Ctx::default()),
            AlgKind::HmacSha1 => DescCtx::HmacSha1(HmacSha1Ctx::default()),
            AlgKind::HmacSha224 | AlgKind::HmacSha256 => {
                DescCtx::HmacSha256(__HmacSha256Ctx::default())
            }
            AlgKind::HmacSha384 | AlgKind::HmacSha512 => {
                DescCtx::HmacSha512(__HmacSha512Ctx::default())
            }
        };
        ShashDesc { alg, ctx }
    }

    pub fn init(&mut self, key: Option<&PreparedKey>) -> i32 {
        match (&mut self.ctx, self.alg.kind) {
            (DescCtx::Sha1(c), _) => sha1_init(c),
            (DescCtx::Sha256(c), AlgKind::Sha224) => {
                c.state.h = SHA224_IV;
                c.bytecount = 0;
            }
            (DescCtx::Sha256(c), _) => {
                c.state.h = SHA256_IV;
                c.bytecount = 0;
            }
            (DescCtx::Sha512(c), AlgKind::Sha384) => {
                c.state.h = SHA384_IV;
                c.bytecount_lo = 0;
                c.bytecount_hi = 0;
            }
            (DescCtx::Sha512(c), _) => {
                c.state.h = SHA512_IV;
                c.bytecount_lo = 0;
                c.bytecount_hi = 0;
            }
            (DescCtx::HmacSha1(c), _) => {
                let PreparedKey::Sha1(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha1_init(c, k);
            }
            (DescCtx::HmacSha256(c), AlgKind::HmacSha224) => {
                let PreparedKey::Sha224(k) = key.unwrap() else {
                    unreachable!()
                };
                __hmac_sha256_init(c, &k.key);
            }
            (DescCtx::HmacSha256(c), _) => {
                let PreparedKey::Sha256(k) = key.unwrap() else {
                    unreachable!()
                };
                __hmac_sha256_init(c, &k.key);
            }
            (DescCtx::HmacSha512(c), AlgKind::HmacSha384) => {
                let PreparedKey::Sha384(k) = key.unwrap() else {
                    unreachable!()
                };
                __hmac_sha512_init(c, &k.key);
            }
            (DescCtx::HmacSha512(c), _) => {
                let PreparedKey::Sha512(k) = key.unwrap() else {
                    unreachable!()
                };
                __hmac_sha512_init(c, &k.key);
            }
        }
        0
    }

    pub fn update(&mut self, data: &[u8]) -> i32 {
        match &mut self.ctx {
            DescCtx::Sha1(c) => sha1_update(c, data, data.len()),
            DescCtx::Sha256(c) => __sha256_update(c, data, data.len()),
            DescCtx::Sha512(c) => __sha512_update(c, data, data.len()),
            DescCtx::HmacSha1(c) => hmac_sha1_update(c, data, data.len()),
            DescCtx::HmacSha256(c) => __sha256_update(&mut c.sha_ctx, data, data.len()),
            DescCtx::HmacSha512(c) => __sha512_update(&mut c.sha_ctx, data, data.len()),
        }
        0
    }

    pub fn finalize(&mut self, out: &mut [u8]) -> i32 {
        let ds = self.alg.digestsize;
        match &mut self.ctx {
            DescCtx::Sha1(c) => sha1_final(c, out),
            DescCtx::Sha256(c) => {
                __sha256_final(c, out, ds);
                *c = __Sha256Ctx::default();
            }
            DescCtx::Sha512(c) => {
                __sha512_final(c, out, ds);
                *c = __Sha512Ctx::default();
            }
            DescCtx::HmacSha1(c) => hmac_sha1_final(c, out),
            // klib's __hmac_*_final helpers are private; the pub API
            // is one final per wrapper type, so dispatch on the alg
            // kind and build the wrapper from the inner ctx (a copy —
            // the zeroize below covers the desc ctx itself, which
            // the pub final cannot see).
            DescCtx::HmacSha256(c) => {
                match self.alg.kind {
                    AlgKind::HmacSha224 => {
                        let mut w = HmacSha224Ctx { ctx: *c };
                        hmac_sha224_final(&mut w, out);
                    }
                    _ => {
                        let mut w = HmacSha256Ctx { ctx: *c };
                        hmac_sha256_final(&mut w, out);
                    }
                }
                *c = __HmacSha256Ctx::default();
            }
            DescCtx::HmacSha512(c) => {
                match self.alg.kind {
                    AlgKind::HmacSha384 => {
                        let mut w = HmacSha384Ctx { ctx: *c };
                        hmac_sha384_final(&mut w, out);
                    }
                    _ => {
                        let mut w = HmacSha512Ctx { ctx: *c };
                        hmac_sha512_final(&mut w, out);
                    }
                }
                *c = __HmacSha512Ctx::default();
            }
        }
        0
    }

    /// One-shot digest op: never touches the desc ctx (fresh ctx inside).
    pub fn digest(&self, key: Option<&PreparedKey>, data: &[u8], out: &mut [u8]) -> i32 {
        match self.alg.kind {
            AlgKind::Sha1 => sha1(data, data.len(), out),
            AlgKind::Sha224 => sha224(data, data.len(), out),
            AlgKind::Sha256 => sha256(data, data.len(), out),
            AlgKind::Sha384 => sha384(data, data.len(), out),
            AlgKind::Sha512 => sha512(data, data.len(), out),
            AlgKind::HmacSha1 => {
                let PreparedKey::Sha1(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha1(k, data, data.len(), out);
            }
            AlgKind::HmacSha224 => {
                let PreparedKey::Sha224(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha224(k, data, data.len(), out);
            }
            AlgKind::HmacSha256 => {
                let PreparedKey::Sha256(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha256(k, data, data.len(), out);
            }
            AlgKind::HmacSha384 => {
                let PreparedKey::Sha384(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha384(k, data, data.len(), out);
            }
            AlgKind::HmacSha512 => {
                let PreparedKey::Sha512(k) = key.unwrap() else {
                    unreachable!()
                };
                hmac_sha512(k, data, data.len(), out);
            }
        }
        0
    }

    /// Full raw ctx bytes (descsize), as the C fold sees them.
    pub fn raw(&self, out: &mut [u8; MAX_DESC]) {
        out.fill(0);
        match &self.ctx {
            DescCtx::Sha1(c) => {
                put_u32s(out, 0, &c.state.h);
                out[24..32].copy_from_slice(&c.bytecount.to_le_bytes());
                out[32..96].copy_from_slice(&c.buf);
            }
            DescCtx::Sha256(c) => {
                put_u32s(out, 0, &c.state.h);
                out[32..40].copy_from_slice(&c.bytecount.to_le_bytes());
                out[40..104].copy_from_slice(&c.buf);
            }
            DescCtx::Sha512(c) => {
                put_u64s(out, 0, &c.state.h);
                out[64..72].copy_from_slice(&c.bytecount_lo.to_le_bytes());
                out[72..80].copy_from_slice(&c.bytecount_hi.to_le_bytes());
                out[80..208].copy_from_slice(&c.buf);
            }
            DescCtx::HmacSha1(c) => {
                put_u32s(out, 0, &c.sha_ctx.state.h);
                out[24..32].copy_from_slice(&c.sha_ctx.bytecount.to_le_bytes());
                out[32..96].copy_from_slice(&c.sha_ctx.buf);
                put_u32s(out, 96, &c.ostate.h);
            }
            DescCtx::HmacSha256(c) => {
                put_u32s(out, 0, &c.sha_ctx.state.h);
                out[32..40].copy_from_slice(&c.sha_ctx.bytecount.to_le_bytes());
                out[40..104].copy_from_slice(&c.sha_ctx.buf);
                put_u32s(out, 104, &c.ostate.h);
            }
            DescCtx::HmacSha512(c) => {
                put_u64s(out, 0, &c.sha_ctx.state.h);
                out[64..72].copy_from_slice(&c.sha_ctx.bytecount_lo.to_le_bytes());
                out[72..80].copy_from_slice(&c.sha_ctx.bytecount_hi.to_le_bytes());
                out[80..208].copy_from_slice(&c.sha_ctx.buf);
                put_u64s(out, 208, &c.ostate.h);
            }
        }
    }

    fn inner_bytecount_lo(&self) -> u64 {
        match &self.ctx {
            DescCtx::Sha1(c) => c.bytecount,
            DescCtx::Sha256(c) => c.bytecount,
            DescCtx::Sha512(c) => c.bytecount_lo,
            DescCtx::HmacSha1(c) => c.sha_ctx.bytecount,
            DescCtx::HmacSha256(c) => c.sha_ctx.bytecount,
            DescCtx::HmacSha512(c) => c.sha_ctx.bytecount_lo,
        }
    }

    /// __crypto_sha*_export: inner ctx with bytecount aligned down, plus
    /// the partial byte. Blob length is statesize.
    pub fn export(&self) -> ([u8; MAX_BLOB], usize) {
        let bs = self.alg.blocksize as u64;
        let partial = (self.inner_bytecount_lo() % bs) as u8;
        let mut blob = [0u8; MAX_BLOB];
        let n = self.alg.statesize;
        let mut raw = [0u8; MAX_DESC];
        self.raw(&mut raw);
        let inner = match self.alg.kind {
            AlgKind::Sha1 | AlgKind::HmacSha1 => 96,
            AlgKind::Sha224 | AlgKind::Sha256 | AlgKind::HmacSha224 | AlgKind::HmacSha256 => 104,
            AlgKind::Sha384 | AlgKind::Sha512 | AlgKind::HmacSha384 | AlgKind::HmacSha512 => 208,
        };
        blob[..inner].copy_from_slice(&raw[..inner]);
        // Re-align bytecount in the blob copy.
        match self.alg.kind {
            AlgKind::Sha1 | AlgKind::HmacSha1 => {
                let bc = u64::from_le_bytes(blob[24..32].try_into().unwrap()) - partial as u64;
                blob[24..32].copy_from_slice(&bc.to_le_bytes());
            }
            AlgKind::Sha224 | AlgKind::Sha256 | AlgKind::HmacSha224 | AlgKind::HmacSha256 => {
                let bc = u64::from_le_bytes(blob[32..40].try_into().unwrap()) - partial as u64;
                blob[32..40].copy_from_slice(&bc.to_le_bytes());
            }
            _ => {
                let bc = u64::from_le_bytes(blob[64..72].try_into().unwrap()) - partial as u64;
                blob[64..72].copy_from_slice(&bc.to_le_bytes());
            }
        }
        blob[n - 1] = partial;
        (blob, n)
    }

    /// __crypto_sha*_export_core: state + bytecount(s), unadjusted, no buf.
    pub fn export_core(&self) -> ([u8; MAX_BLOB], usize) {
        let n = self.alg.descsize - self.alg.blocksize;
        let mut blob = [0u8; MAX_BLOB];
        let mut raw = [0u8; MAX_DESC];
        self.raw(&mut raw);
        blob[..n].copy_from_slice(&raw[..n]);
        (blob, n)
    }

    fn parse_inner(blob: &[u8], kind: AlgKind) -> DescCtx {
        match kind {
            AlgKind::Sha1 => {
                let mut c = Sha1Ctx::default();
                get_u32s(blob, 0, &mut c.state.h);
                c.bytecount = u64::from_le_bytes(blob[24..32].try_into().unwrap());
                c.buf.copy_from_slice(&blob[32..96]);
                DescCtx::Sha1(c)
            }
            AlgKind::Sha224 | AlgKind::Sha256 => {
                let mut c = __Sha256Ctx::default();
                get_u32s(blob, 0, &mut c.state.h);
                c.bytecount = u64::from_le_bytes(blob[32..40].try_into().unwrap());
                c.buf.copy_from_slice(&blob[40..104]);
                DescCtx::Sha256(c)
            }
            AlgKind::Sha384 | AlgKind::Sha512 => {
                let mut c = __Sha512Ctx::default();
                get_u64s(blob, 0, &mut c.state.h);
                c.bytecount_lo = u64::from_le_bytes(blob[64..72].try_into().unwrap());
                c.bytecount_hi = u64::from_le_bytes(blob[72..80].try_into().unwrap());
                c.buf.copy_from_slice(&blob[80..208]);
                DescCtx::Sha512(c)
            }
            AlgKind::HmacSha1 => {
                let mut c = HmacSha1Ctx::default();
                get_u32s(blob, 0, &mut c.sha_ctx.state.h);
                c.sha_ctx.bytecount = u64::from_le_bytes(blob[24..32].try_into().unwrap());
                c.sha_ctx.buf.copy_from_slice(&blob[32..96]);
                DescCtx::HmacSha1(c)
            }
            AlgKind::HmacSha224 | AlgKind::HmacSha256 => {
                let mut c = __HmacSha256Ctx::default();
                get_u32s(blob, 0, &mut c.sha_ctx.state.h);
                c.sha_ctx.bytecount = u64::from_le_bytes(blob[32..40].try_into().unwrap());
                c.sha_ctx.buf.copy_from_slice(&blob[40..104]);
                DescCtx::HmacSha256(c)
            }
            AlgKind::HmacSha384 | AlgKind::HmacSha512 => {
                let mut c = __HmacSha512Ctx::default();
                get_u64s(blob, 0, &mut c.sha_ctx.state.h);
                c.sha_ctx.bytecount_lo = u64::from_le_bytes(blob[64..72].try_into().unwrap());
                c.sha_ctx.bytecount_hi = u64::from_le_bytes(blob[72..80].try_into().unwrap());
                c.sha_ctx.buf.copy_from_slice(&blob[80..208]);
                DescCtx::HmacSha512(c)
            }
        }
    }

    /// __crypto_sha*_import: whole inner ctx from the blob; for HMAC the
    /// ostate comes from the tfm key, never from the blob. The blob's last
    /// byte is the partial count the export stripped: added back here.
    pub fn import(&mut self, blob: &[u8], key: Option<&PreparedKey>) {
        let partial = blob[self.alg.statesize - 1] as u64;
        let mut ctx = Self::parse_inner(blob, self.alg.kind);
        match (&mut ctx, key) {
            (DescCtx::HmacSha1(c), Some(PreparedKey::Sha1(k))) => c.ostate = k.ostate,
            (DescCtx::HmacSha256(c), Some(PreparedKey::Sha224(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha256(c), Some(PreparedKey::Sha256(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha512(c), Some(PreparedKey::Sha384(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha512(c), Some(PreparedKey::Sha512(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha1(_), _)
            | (DescCtx::HmacSha256(_), _)
            | (DescCtx::HmacSha512(_), _) => {
                unreachable!()
            }
            _ => {}
        }
        match &mut ctx {
            DescCtx::Sha1(c) => c.bytecount += partial,
            DescCtx::Sha256(c) => c.bytecount += partial,
            DescCtx::Sha512(c) => c.bytecount_lo += partial,
            DescCtx::HmacSha1(c) => c.sha_ctx.bytecount += partial,
            DescCtx::HmacSha256(c) => c.sha_ctx.bytecount += partial,
            DescCtx::HmacSha512(c) => c.sha_ctx.bytecount_lo += partial,
        }
        self.ctx = ctx;
    }

    /// __crypto_sha*_import_core: state + bytecount(s) only; buf stays zero.
    pub fn import_core(&mut self, blob: &[u8], key: Option<&PreparedKey>) {
        let mut full = [0u8; MAX_BLOB];
        let n = self.alg.descsize - self.alg.blocksize;
        full[..n].copy_from_slice(&blob[..n]);
        // Pad the missing buf with zeros, then import as a full blob whose
        // trailing partial byte is 0 (core blobs carry none).
        let mut ctx = Self::parse_inner(&full, self.alg.kind);
        match (&mut ctx, key) {
            (DescCtx::HmacSha1(c), Some(PreparedKey::Sha1(k))) => c.ostate = k.ostate,
            (DescCtx::HmacSha256(c), Some(PreparedKey::Sha224(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha256(c), Some(PreparedKey::Sha256(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha512(c), Some(PreparedKey::Sha384(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha512(c), Some(PreparedKey::Sha512(k))) => c.ostate = k.key.ostate,
            (DescCtx::HmacSha1(_), _)
            | (DescCtx::HmacSha256(_), _)
            | (DescCtx::HmacSha512(_), _) => {
                unreachable!()
            }
            _ => {}
        }
        self.ctx = ctx;
    }
}

/// Boot selftest for the shash registry. Returns true when every check
/// passes; the caller prints and asserts on it.
pub fn shash_selftest() -> bool {
    // Layout: the C struct sizes, including the hmac_sha1 120-byte round-up.
    if core::mem::size_of::<Sha1Ctx>() != 96
        || core::mem::size_of::<HmacSha1Ctx>() != 120
        || core::mem::size_of::<__Sha256Ctx>() != 104
        || core::mem::size_of::<__HmacSha256Ctx>() != 136
        || core::mem::size_of::<__Sha512Ctx>() != 208
        || core::mem::size_of::<__HmacSha512Ctx>() != 272
    {
        return false;
    }
    // Registry: all 10 names resolve, unknown names do not, fields match.
    for a in ALGS.iter() {
        let Some(f) = find(a.name) else { return false };
        if f.driver_name != a.driver_name
            || f.priority != 300
            || f.blocksize != a.kind.blocksize()
            || f.ctxsize != a.kind.ctxsize()
            || f.has_setkey != a.kind.is_hmac()
            || f.digestsize != a.kind.digestsize()
            || f.descsize != a.kind.descsize()
            || f.statesize != a.kind.statesize()
        {
            return false;
        }
    }
    if find("sha999").is_some() || find("").is_some() {
        return false;
    }
    // Digest through the table: sha256("abc").
    let alg = find("sha256").unwrap();
    let d = ShashDesc::new(alg);
    let mut out = [0u8; MAX_DIGEST];
    d.digest(None, b"abc", &mut out);
    if out[..32]
        != [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    {
        return false;
    }
    // Streaming equals one-shot, and final zeroizes the desc.
    let mut d = ShashDesc::new(alg);
    d.init(None);
    d.update(b"a");
    d.update(b"bc");
    d.finalize(&mut out);
    if out[..32]
        != [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    {
        return false;
    }
    let mut raw = [0u8; MAX_DESC];
    d.raw(&mut raw);
    if raw[..104].iter().any(|b| *b != 0) {
        return false;
    }
    // HMAC through the table: hmac-sha256("key", fox) == f7bc83f4...
    let alg = find("hmac(sha256)").unwrap();
    let mut tfm = ShashTfm::new();
    tfm.setkey(alg, b"key");
    let d = ShashDesc::new(alg);
    d.digest(
        tfm.key.as_ref(),
        b"The quick brown fox jumps over the lazy dog",
        &mut out,
    );
    if out[..4] != [0xf7, 0xbc, 0x83, 0xf4] {
        return false;
    }
    // Export/import round-trip, unaligned split (500/500 of 1000 'a's).
    let alg = find("sha256").unwrap();
    let msg = [b'a'; 1000];
    let mut da = ShashDesc::new(alg);
    da.init(None);
    da.update(&msg[..500]);
    let (blob, _) = da.export();
    let mut db = ShashDesc::new(alg);
    db.import(&blob, None);
    db.update(&msg[500..]);
    db.finalize(&mut out);
    let mut want = [0u8; MAX_DIGEST];
    da.digest(None, &msg, &mut want);
    if out[..32] != want[..32] {
        return false;
    }
    // export_core/import_core, block-aligned split (sha512, 256/744).
    let alg = find("sha512").unwrap();
    let mut da = ShashDesc::new(alg);
    da.init(None);
    da.update(&msg[..256]);
    let (blob, _) = da.export_core();
    let mut db = ShashDesc::new(alg);
    db.import_core(&blob, None);
    db.update(&msg[256..]);
    db.finalize(&mut out);
    let mut want = [0u8; MAX_DIGEST];
    da.digest(None, &msg, &mut want);
    if out[..64] != want[..64] {
        return false;
    }
    // Zero-message hashes agree with the one-shot empty digest.
    let alg = find("sha1").unwrap();
    let d = ShashDesc::new(alg);
    d.digest(None, b"", &mut out);
    out[..20] == SHA1_ZERO_MESSAGE_HASH
}
