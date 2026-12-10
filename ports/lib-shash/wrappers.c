/* Scalar wrappers around crypto/sha1.c, crypto/sha256.c, crypto/sha512.c
 * (the shash registration glue) for the rust-anything differential port,
 * same convention as ports/lib-sha.
 *
 * Every export returns a u64: digests, exported state blobs and the
 * descriptor fields are folded through fnv1a and mixed with the input
 * descriptors via mix().  The ctypes bridge only carries scalars; a u64
 * fold keeps both sides inside #![forbid(unsafe_code)].
 *
 * The glue is driven THROUGH its own shash_alg tables (glue_sha*.c
 * accessors), never by calling the static crypto_*_ ops directly: the
 * descriptor contents (names, priorities, sizes, op presence) are part
 * of the recorded behavior, not just the digests.
 *
 * The tfm/desc model: a test tfm owns a key area (cra_ctxsize bytes,
 * max 128 for hmac-sha512) and each test desc owns a ctx area (descsize
 * bytes, max 272 for hmac-sha512).  Both areas are memset to zero before
 * use, so the export memcpy (which copies whole structs, padding and
 * stale buf bytes included) is deterministic on both sides.
 *
 * Determinism: all content comes from a seeded xorshift64.  record forks
 * per case so the static tables start fresh, and every wrapper refills
 * what it reads.
 *
 * Visibility: the crypto headers are included inside a hidden-visibility
 * pragma so every kernel API call inside this shared object binds to our
 * definitions instead of going through the interposable global scope —
 * same interposition hazard class as the lib-sha wave (other crypto
 * libraries export names like sha256_init/sha1_update).  libc string.h is
 * included first at default visibility so its declarations stay
 * interposable-free but resolvable (this unit defines no libc symbol).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <sys/types.h>
#include "linux/compiler.h"	/* __aligned */
#include "linux/kernel.h"	/* ARRAY_SIZE */
#include "glue_access.h"

#pragma GCC visibility push(hidden)
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <crypto/internal/hash.h>
#pragma GCC visibility pop

#define BSZ 1536	/* message buffers: len is mapped into 0..1500 */
#define KSZ 256		/* HMAC key buffer: key_len is mapped into 0..200 */
#define MAX_DESC 272	/* sizeof(struct hmac_sha512_ctx), the largest desc */
#define MAX_KEY 128	/* sizeof(struct hmac_sha512_key), the largest key */
#define MAX_BLOB 209	/* SHA512_SHASH_STATE_SIZE, the largest export blob */
#define MAX_DIGEST 64	/* SHA512_DIGEST_SIZE */

static uint64_t rng_state;
static uint64_t xs64(void)
{
	uint64_t x = rng_state;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	rng_state = x;
	return x * 2685821657736338717ULL;
}

static uint64_t uabs64(int64_t v)
{
	return v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v;
}

static size_t blen(int64_t v, size_t cap)
{
	return (size_t)(uabs64(v) % cap);
}

static uint64_t fnv1a_h(uint64_t h, const void *p, size_t n)
{
	const uint8_t *b = p;
	size_t i;
	for (i = 0; i < n; i++) {
		h ^= b[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t fnv1a(const void *p, size_t n)
{
	return fnv1a_h(14695981039346656037ULL, p, n);
}

/* Result mixer: every recorded output depends on all three inputs. */
static uint64_t mix(uint64_t a, uint64_t b, uint64_t c)
{
	uint64_t h = a * 0x9E3779B97F4A7C15ULL;
	h = (h ^ b) * 0xC2B2AE3D27D4EB4FULL;
	h = (h ^ c) * 0x165667B19E3779F9ULL;
	h ^= h >> 32;
	return h;
}

/* Deterministic raw bytes (may contain zeros). */
static void fill_raw(u8 *b, size_t n, uint64_t seed)
{
	size_t i;
	rng_state = seed | 1;
	for (i = 0; i < n; i++)
		b[i] = (u8)xs64();
}

/* Length selection.  mode&1 picks from a boundary table instead of the
 * uniform 0..1500 range: for the 64-byte-block digests (SHA-1/224/256)
 * the padding edge sits at 56 and the buffer seam at 64; for the
 * 128-byte-block digests (SHA-384/512) at 112/128.  The tables hit both
 * edges +/-1, whole-block multiples, and the buffer cap. */
static const size_t edge64[] = {
	0, 1, 2, 7, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129,
	191, 192, 256, 511, 512, 1024, 1500,
};
static const size_t edge128[] = {
	0, 1, 2, 7, 55, 56, 111, 112, 113, 119, 120, 127, 128, 129,
	239, 240, 255, 256, 257, 384, 1024, 1500,
};

static size_t pick_len(int64_t v, int64_t mode, unsigned int blocksize)
{
	const size_t *tab = blocksize == 64 ? edge64 : edge128;
	size_t ntab = blocksize == 64 ? ARRAY_SIZE(edge64) : ARRAY_SIZE(edge128);
	if (mode & 1)
		return tab[blen(v, ntab)];
	return blen(v, BSZ - 35);	/* 0..1500 */
}

/* HMAC key lengths: includes values over each block size (64 and 128)
 * so the raw_key_len > blocksize key-hashing path is hit, plus 0. */
static const size_t klens[] = {
	0, 1, 16, 20, 32, 48, 55, 63, 64, 65, 100, 111, 127, 128, 129,
	160, 192, 200,
};

static size_t pick_klen(int64_t v, int64_t mode)
{
	if (mode & 2)
		return klens[blen(v, ARRAY_SIZE(klens))];
	return blen(v, KSZ - 55);	/* 0..200 */
}

/* Chunked-update step selection.  mode&8 cycles a seeded walk through
 * the boundary table (each update call gets the next size), mode&16
 * fixes a tiny 1..16 step, otherwise a fixed 1..160 step. */
static const size_t chunk_tab[] = {
	1, 2, 3, 7, 16, 31, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129,
};

static size_t chunk_at(int64_t c, int64_t mode, size_t i)
{
	if (mode & 8)
		return chunk_tab[(blen(c, ARRAY_SIZE(chunk_tab)) + i) %
				 ARRAY_SIZE(chunk_tab)];
	if (mode & 16)
		return blen(c, 16) + 1;
	return blen(c, 160) + 1;
}

/* ---- the three glue tables as one 10-alg registry ----------------------- */
/* Index order: 0 sha1, 1 hmac(sha1), 2 sha224, 3 sha256, 4 hmac(sha224),
 * 5 hmac(sha256), 6 sha384, 7 sha512, 8 hmac(sha384), 9 hmac(sha512). */

static const struct shash_alg *T1, *T2, *T3;
static unsigned int N1, N2, N3;

static void load_tables(void)
{
	T1 = shash_sha1_algs(&N1);
	T2 = shash_sha256_algs(&N2);
	T3 = shash_sha512_algs(&N3);
}

static const struct shash_alg *alg10(unsigned int i)
{
	i %= 10;
	if (i < 2)
		return &T1[i];
	if (i < 6)
		return &T2[i - 2];
	return &T3[i - 6];
}

static const unsigned int plain_idx[5] = { 0, 2, 3, 6, 7 };
static const unsigned int hmac_idx[5] = { 1, 4, 5, 8, 9 };

/* ---- tfm/desc model ------------------------------------------------------ */

struct test_tfm {
	struct crypto_shash base;
	u8 key[MAX_KEY] __aligned(8);
};

struct test_desc {
	struct shash_desc base;
	u8 ctx[MAX_DESC] __aligned(8);
};

static void tfm_init(struct test_tfm *tfm)
{
	memset(tfm, 0, sizeof *tfm);
	tfm->base.ctx = tfm->key;
}

static void desc_init(struct test_desc *d, struct test_tfm *tfm)
{
	memset(d, 0, sizeof *d);
	d->base.tfm = tfm ? &tfm->base : NULL;
	d->base.__ctx = d->ctx;
}

/* Feed buf[off..off+n) through a->update in chunked calls, continuing
 * the chunk walk at *k.  Returns the mixed update return codes. */
static uint64_t feed_chunks(const struct shash_alg *a, struct shash_desc *d,
			    const u8 *buf, size_t off, size_t n,
			    int64_t chunk, int64_t mode, size_t *k)
{
	uint64_t rc = 0;
	size_t i = 0;
	while (i < n) {
		size_t c = chunk_at(chunk, mode, (*k)++);
		if (c > n - i)
			c = n - i;
		rc = mix(rc, (uint64_t)(uint32_t)a->update(d, buf + off + i,
							   (unsigned int)c),
			 c);
		i += c;
	}
	return rc;
}

/* ---- descriptors ---------------------------------------------------------- */

uint64_t wrap_shash_desc(uint64_t alg, int64_t mode)
{
	const struct shash_alg *a;
	uint64_t h = 14695981039346656037ULL;
	uint64_t ops = 0;
	load_tables();
	a = alg10((unsigned int)uabs64((int64_t)alg));
	h = fnv1a_h(h, a->base.cra_name, strlen(a->base.cra_name));
	h = fnv1a_h(h, a->base.cra_driver_name,
		    strlen(a->base.cra_driver_name));
	h = mix(h, a->base.cra_priority, a->base.cra_blocksize);
	h = mix(h, a->base.cra_ctxsize, a->digestsize);
	h = mix(h, a->descsize, a->statesize);
	if (a->setkey)
		ops |= 1;
	if (a->init)
		ops |= 2;
	if (a->update)
		ops |= 4;
	if (a->final)
		ops |= 8;
	if (a->digest)
		ops |= 16;
	if (a->export)
		ops |= 32;
	if (a->import)
		ops |= 64;
	if (a->export_core)
		ops |= 128;
	if (a->import_core)
		ops |= 256;
	h = mix(h, N1, N2);
	h = mix(h, N3, ops);
	return mix(h, (uint64_t)mode, 0xD35C);
}

/* ---- plain streaming: init + chunked update + final ---------------------- */
/* After final() the lib has memzero_explicit()'d the ctx, so folding the
 * desc area verifies zeroization on both sides too. */

uint64_t wrap_shash_stream(uint64_t alg, uint64_t seed, int64_t len,
			   int64_t chunk, int64_t mode)
{
	const struct shash_alg *a;
	struct test_desc d;
	u8 buf[BSZ];
	u8 out[MAX_DIGEST];
	size_t n, k = 0;
	uint64_t rcu;
	int r1, rf;
	load_tables();
	a = alg10(plain_idx[uabs64((int64_t)alg) % 5]);
	n = pick_len(len, mode, a->base.cra_blocksize);
	fill_raw(buf, n, seed);
	desc_init(&d, NULL);
	r1 = a->init(&d.base);
	rcu = feed_chunks(a, &d.base, buf, 0, n, chunk, mode, &k);
	if (mode & 4)
		rcu = mix(rcu,
			  (uint64_t)(uint32_t)a->update(&d.base, buf, 0), 0);
	rf = a->final(&d.base, out);
	return mix(fnv1a(out, a->digestsize), fnv1a(d.ctx, a->descsize),
		   mix((uint64_t)(uint32_t)r1, rcu, (uint64_t)(uint32_t)rf) ^
		   ((uint64_t)n << 8 | k));
}

/* ---- plain one-shot: digest op ------------------------------------------- */
/* The digest op must not disturb the desc: folding the post-digest ctx
 * pins it to the post-init state (IV + zero bytecount + zero buf). */

uint64_t wrap_shash_digest(uint64_t alg, uint64_t seed, int64_t len,
			   int64_t mode)
{
	const struct shash_alg *a;
	struct test_desc d;
	u8 buf[BSZ];
	u8 out[MAX_DIGEST];
	size_t n;
	int r1, rd;
	load_tables();
	a = alg10(plain_idx[uabs64((int64_t)alg) % 5]);
	n = pick_len(len, mode, a->base.cra_blocksize);
	fill_raw(buf, n, seed);
	desc_init(&d, NULL);
	r1 = a->init(&d.base);
	rd = a->digest(&d.base, buf, (unsigned int)n, out);
	return mix(fnv1a(out, a->digestsize), fnv1a(d.ctx, a->descsize),
		   mix((uint64_t)(uint32_t)r1, (uint64_t)(uint32_t)rd,
		       (uint64_t)n));
}

/* ---- export/import round-trip -------------------------------------------- */
/* mode&1 selects the export_core/import_core pair instead of the full
 * export/import pair.  export_core only preserves the compression state
 * + bytecount (offsetof(ctx, buf) bytes) — the partial-block bytes in
 * buf are lost, so the round-trip only reproduces the uninterrupted
 * digest when the split point is block-aligned (mode&2).  With an
 * unaligned split the resumed digest diverges from the uninterrupted
 * one — both sides must agree on the divergent value, and the eq flag
 * records which case this is. */

uint64_t wrap_shash_export_import(uint64_t alg, uint64_t seed, int64_t len,
				  int64_t mode)
{
	const struct shash_alg *a;
	struct test_desc da, db, dr;
	u8 buf[BSZ];
	u8 out1[MAX_DIGEST], out2[MAX_DIGEST];
	u8 blob[MAX_BLOB];
	size_t n, split, blen;
	unsigned int bs;
	int core, re, ri, ru, rf;
	uint64_t eq;
	load_tables();
	a = alg10(plain_idx[uabs64((int64_t)alg) % 5]);
	bs = a->base.cra_blocksize;
	n = pick_len(len, mode, bs);
	fill_raw(buf, n, seed);
	core = (mode & 1) != 0;
	if (!core)
		split = n / 2;
	else if (mode & 2)
		split = (n / bs) * bs;
	else
		split = n / 2;

	/* Uninterrupted reference. */
	desc_init(&dr, NULL);
	a->init(&dr.base);
	a->update(&dr.base, buf, (unsigned int)n);
	a->final(&dr.base, out1);

	/* Export leg. */
	desc_init(&da, NULL);
	a->init(&da.base);
	a->update(&da.base, buf, (unsigned int)split);
	if (!core) {
		re = a->export(&da.base, blob);
		blen = a->statesize;
	} else {
		re = a->export_core(&da.base, blob);
		blen = a->descsize - bs;
	}

	/* Import leg. */
	desc_init(&db, NULL);
	if (!core)
		ri = a->import(&db.base, blob);
	else
		ri = a->import_core(&db.base, blob);
	ru = a->update(&db.base, buf + split, (unsigned int)(n - split));
	rf = a->final(&db.base, out2);
	eq = (memcmp(out1, out2, a->digestsize) == 0);
	return mix(fnv1a(out2, a->digestsize), fnv1a(blob, blen),
		   mix((uint64_t)(uint32_t)re, (uint64_t)(uint32_t)ri,
		       (uint64_t)(uint32_t)rf) ^
		   ((uint64_t)(uint32_t)ru << 8 | eq << 16 | split));
}

/* ---- HMAC streaming / digest / export-import ------------------------------ */
/* mode&1: one-shot digest op instead of the stream.  mode&2: full
 * export/import round-trip mid-stream (same key — the import restores
 * ostate from the tfm key, so the resumed MAC equals the uninterrupted
 * one).  mode&4: re-key the tfm with a second key before import — the
 * import restores ostate from the NEW key, so the resumed MAC mixes the
 * inner state of key 1 with the outer state of key 2 and diverges; both
 * sides must agree on the divergent value, and the eq flag records it. */

uint64_t wrap_shash_hmac(uint64_t kseed, int64_t klen, uint64_t seed,
			 int64_t len, int64_t chunk, int64_t mode)
{
	const struct shash_alg *a;
	struct test_tfm tfm, tfm1;
	struct test_desc d, db, dr;
	u8 kbuf[KSZ], kbuf2[KSZ];
	u8 buf[BSZ];
	u8 out[MAX_DIGEST], out1[MAX_DIGEST];
	u8 blob[MAX_BLOB];
	size_t kl, n, split, k = 0;
	uint64_t rcu;
	int rs, r1, rd, re, ri, rf;
	uint64_t eq;
	load_tables();
	a = alg10(hmac_idx[uabs64((int64_t)seed) % 5]);
	kl = pick_klen(klen, mode);
	n = pick_len(len, mode, a->base.cra_blocksize);
	fill_raw(kbuf, kl, kseed);
	fill_raw(buf, n, seed);
	tfm_init(&tfm);
	desc_init(&d, &tfm);
	rs = a->setkey(&tfm.base, kbuf, (unsigned int)kl);
	if (mode & 1) {
		rd = a->digest(&d.base, buf, (unsigned int)n, out);
		return mix(fnv1a(out, a->digestsize),
			   fnv1a(d.ctx, a->descsize),
			   mix((uint64_t)(uint32_t)rs,
			       (uint64_t)(uint32_t)rd, (uint64_t)n) ^ kl);
	}
	r1 = a->init(&d.base);
	split = n / 2;
	rcu = feed_chunks(a, &d.base, buf, 0, split, chunk, mode, &k);
	if (mode & 2 || mode & 4) {
		if (mode & 4) {
			fill_raw(kbuf2, kl,
				 kseed ^ 0x5EED5EED5EED5EEDULL);
			a->setkey(&tfm.base, kbuf2, (unsigned int)kl);
		}
		re = a->export(&d.base, blob);
		desc_init(&db, &tfm);
		ri = a->import(&db.base, blob);
		rcu = mix(rcu,
			  feed_chunks(a, &db.base, buf, split, n - split,
				      chunk, mode, &k),
			  (uint64_t)re);
		rf = a->final(&db.base, out);
		/* Uninterrupted reference with the ORIGINAL key. */
		tfm_init(&tfm1);
		desc_init(&dr, &tfm1);
		a->setkey(&tfm1.base, kbuf, (unsigned int)kl);
		a->init(&dr.base);
		a->update(&dr.base, buf, (unsigned int)n);
		a->final(&dr.base, out1);
		eq = (memcmp(out, out1, a->digestsize) == 0);
		return mix(fnv1a(out, a->digestsize),
			   fnv1a(blob, a->statesize),
			   mix((uint64_t)(uint32_t)rs,
			       mix((uint64_t)(uint32_t)ri,
				   (uint64_t)(uint32_t)rf, rcu),
			       (uint64_t)(uint32_t)r1) ^
			   (eq << 8 | split));
	}
	rcu = mix(rcu,
		  feed_chunks(a, &d.base, buf, split, n - split, chunk,
			      mode, &k),
		  0);
	rf = a->final(&d.base, out);
	return mix(fnv1a(out, a->digestsize), fnv1a(d.ctx, a->descsize),
		   mix((uint64_t)(uint32_t)rs,
		       mix((uint64_t)(uint32_t)r1, rcu,
			   (uint64_t)(uint32_t)rf),
		       (uint64_t)n) ^
		   ((uint64_t)kl << 8 | k));
}

/* ---- *_zero_message_hash constants ---------------------------------------- */
/* The kernel exports sha*_zero_message_hash from crypto/sha*.c.  These
 * are the published values; the wrapper folds each constant, the
 * empty-message digest computed through the glue's own digest op, and
 * whether they agree — so the Rust port must produce both identical
 * constants and identical digests. */

uint64_t wrap_shash_zero_hashes(uint64_t mode)
{
	const struct shash_alg *a;
	struct test_desc d;
	u8 buf[BSZ];
	u8 out[MAX_DIGEST];
	uint64_t h = mode;
	load_tables();
	h = mix(h, fnv1a(sha1_zero_message_hash, SHA1_DIGEST_SIZE), 0x1);
	h = mix(h, fnv1a(sha224_zero_message_hash, SHA224_DIGEST_SIZE),
		0x224);
	h = mix(h, fnv1a(sha256_zero_message_hash, SHA256_DIGEST_SIZE),
		0x256);
	h = mix(h, fnv1a(sha384_zero_message_hash, SHA384_DIGEST_SIZE),
		0x384);
	h = mix(h, fnv1a(sha512_zero_message_hash, SHA512_DIGEST_SIZE),
		0x512);
	memset(buf, 0, sizeof buf);
	a = alg10(0);
	desc_init(&d, NULL);
	a->init(&d.base);
	a->digest(&d.base, buf, 0, out);
	h = mix(h, fnv1a(out, a->digestsize),
		(uint64_t)(memcmp(out, sha1_zero_message_hash,
				   SHA1_DIGEST_SIZE) == 0));
	a = alg10(2);
	desc_init(&d, NULL);
	a->init(&d.base);
	a->digest(&d.base, buf, 0, out);
	h = mix(h, fnv1a(out, a->digestsize),
		(uint64_t)(memcmp(out, sha224_zero_message_hash,
				   SHA224_DIGEST_SIZE) == 0));
	a = alg10(3);
	desc_init(&d, NULL);
	a->init(&d.base);
	a->digest(&d.base, buf, 0, out);
	h = mix(h, fnv1a(out, a->digestsize),
		(uint64_t)(memcmp(out, sha256_zero_message_hash,
				   SHA256_DIGEST_SIZE) == 0));
	a = alg10(6);
	desc_init(&d, NULL);
	a->init(&d.base);
	a->digest(&d.base, buf, 0, out);
	h = mix(h, fnv1a(out, a->digestsize),
		(uint64_t)(memcmp(out, sha384_zero_message_hash,
				   SHA384_DIGEST_SIZE) == 0));
	a = alg10(7);
	desc_init(&d, NULL);
	a->init(&d.base);
	a->digest(&d.base, buf, 0, out);
	h = mix(h, fnv1a(out, a->digestsize),
		(uint64_t)(memcmp(out, sha512_zero_message_hash,
				   SHA512_DIGEST_SIZE) == 0));
	return h;
}
