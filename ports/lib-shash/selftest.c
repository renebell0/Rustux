/* Independent sanity checks for the lib-shash port unit: the 10-alg shash
 * registry, the tfm/desc ops, export/import round-trips and the published
 * digest/HMAC vectors — not the recorded corpus.  Prints FAIL lines and
 * returns the failure count. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <crypto/hmac.h>
#include <crypto/internal/hash.h>
#include "glue_access.h"

uint64_t wrap_shash_desc(uint64_t alg, int64_t mode);
uint64_t wrap_shash_stream(uint64_t alg, uint64_t seed, int64_t len, int64_t chunk, int64_t mode);
uint64_t wrap_shash_digest(uint64_t alg, uint64_t seed, int64_t len, int64_t mode);
uint64_t wrap_shash_export_import(uint64_t alg, uint64_t seed, int64_t len, int64_t mode);
uint64_t wrap_shash_hmac(uint64_t kseed, int64_t klen, uint64_t seed, int64_t len, int64_t chunk, int64_t mode);
uint64_t wrap_shash_zero_hashes(uint64_t mode);

static int fails;

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void ckhex(const char *name, const u8 *d, size_t n, const char *hex)
{
	size_t i;
	for (i = 0; i < n; i++) {
		int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
		if (hi < 0 || lo < 0 || d[i] != (u8)((hi << 4) | lo)) {
			printf("FAIL %s: byte %zu got %02x want %s\n",
			       name, i, d[i], hex);
			fails++;
			return;
		}
	}
	if (hex[2 * n]) {
		printf("FAIL %s: expected digest longer than %zu\n", name, n);
		fails++;
	}
}

static void ck(int ok, const char *name)
{
	if (!ok) {
		printf("FAIL %s\n", name);
		fails++;
	}
}

/* ---- tfm/desc model (same shape as wrappers.c) ---- */

struct test_tfm {
	struct crypto_shash base;
	u8 key[128] __aligned(8);
};

struct test_desc {
	struct shash_desc base;
	u8 ctx[272] __aligned(8);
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

static const struct shash_alg *alg10(unsigned int i)
{
	static const struct shash_alg *t1, *t2, *t3;
	static unsigned int n1, n2, n3;
	if (!t1) {
		t1 = shash_sha1_algs(&n1);
		t2 = shash_sha256_algs(&n2);
		t3 = shash_sha512_algs(&n3);
	}
	i %= 10;
	if (i < 2) return &t1[i];
	if (i < 6) return &t2[i - 2];
	return &t3[i - 6];
}

int main(void)
{
	static const char *names[10] = {
		"sha1", "hmac(sha1)", "sha224", "sha256", "hmac(sha224)",
		"hmac(sha256)", "sha384", "sha512", "hmac(sha384)", "hmac(sha512)",
	};
	static const char *drivers[10] = {
		"sha1-lib", "hmac-sha1-lib", "sha224-lib", "sha256-lib",
		"hmac-sha224-lib", "hmac-sha256-lib", "sha384-lib", "sha512-lib",
		"hmac-sha384-lib", "hmac-sha512-lib",
	};
	static const unsigned int blocks[10] = { 64, 64, 64, 64, 64, 64, 128, 128, 128, 128 };
	static const unsigned int digests[10] = { 20, 20, 28, 32, 28, 32, 48, 64, 48, 64 };
	static const unsigned int descs[10] = { 96, 120, 104, 104, 136, 136, 208, 208, 272, 272 };
	static const unsigned int states[10] = { 97, 97, 105, 105, 105, 105, 209, 209, 209, 209 };
	static const unsigned int ctxs[10] = { 0, 40, 0, 0, 64, 64, 0, 0, 128, 128 };
	static const char msg[] = "The quick brown fox jumps over the lazy dog";
	static u8 mil[1000000];
	u8 d[SHA512_DIGEST_SIZE], d2[SHA512_DIGEST_SIZE];
	u8 blob[209];
	struct test_tfm tfm;
	struct test_desc da, db;
	unsigned int i, n1, n2, n3;

	memset(mil, 'a', sizeof mil);

	/* ---- registration entry points + table counts ---- */
	ck(shash_sha1_mod_init() == 0, "sha1 mod_init");
	ck(shash_sha256_mod_init() == 0, "sha256 mod_init");
	ck(shash_sha512_mod_init() == 0, "sha512 mod_init");
	shash_sha1_algs(&n1);
	shash_sha256_algs(&n2);
	shash_sha512_algs(&n3);
	ck(n1 == 2 && n2 == 4 && n3 == 4, "alg counts 2/4/4");

	/* ---- descriptor fields for all 10 algs ---- */
	for (i = 0; i < 10; i++) {
		const struct shash_alg *a = alg10(i);
		ck(!strcmp(a->base.cra_name, names[i]), "cra_name");
		ck(!strcmp(a->base.cra_driver_name, drivers[i]), "cra_driver_name");
		ck(a->base.cra_priority == 300, "cra_priority 300");
		ck(a->base.cra_blocksize == blocks[i], "cra_blocksize");
		ck(a->base.cra_ctxsize == ctxs[i], "cra_ctxsize");
		ck(a->digestsize == digests[i], "digestsize");
		ck(a->descsize == descs[i], "descsize");
		ck(a->statesize == states[i], "statesize");
		ck(a->init && a->update && a->final && a->digest && a->export &&
		   a->import && a->export_core && a->import_core, "ops present");
		ck((a->setkey != NULL) == (i == 1 || i == 4 || i == 5 || i == 8 || i == 9),
		   "setkey only on hmac");
	}

	/* ---- one-shot canonical vectors through the digest op ---- */
	desc_init(&da, NULL);
	alg10(0)->digest(&da.base, (const u8 *)"abc", 3, d);
	ckhex("sha1(abc)", d, 20, "a9993e364706816aba3e25717850c26c9cd0d89d");
	desc_init(&da, NULL);
	alg10(2)->digest(&da.base, (const u8 *)"abc", 3, d);
	ckhex("sha224(abc)", d, 28, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
	desc_init(&da, NULL);
	alg10(3)->digest(&da.base, (const u8 *)"abc", 3, d);
	ckhex("sha256(abc)", d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	desc_init(&da, NULL);
	alg10(6)->digest(&da.base, (const u8 *)"abc", 3, d);
	ckhex("sha384(abc)", d, 48,
	      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
	      "8086072ba1e7cc2358baeca134c825a7");
	desc_init(&da, NULL);
	alg10(7)->digest(&da.base, (const u8 *)"abc", 3, d);
	ckhex("sha512(abc)", d, 64,
	      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
	      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
	desc_init(&da, NULL);
	alg10(7)->digest(&da.base, mil, sizeof mil, d);
	ckhex("sha512(a*1e6)", d, 64,
	      "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
	      "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
	desc_init(&da, NULL);
	alg10(0)->digest(&da.base, mil, sizeof mil, d);
	ckhex("sha1(a*1e6)", d, 20, "34aa973cd4c4daa4f61eeb2bdbad27316534016f");

	/* ---- streaming equals one-shot, at the pad edges ---- */
	desc_init(&da, NULL);
	alg10(0)->init(&da.base);
	alg10(0)->update(&da.base, mil, 55);
	alg10(0)->update(&da.base, mil + 55, 1);
	alg10(0)->update(&da.base, mil + 56, 8);
	alg10(0)->update(&da.base, mil + 64, 936);
	alg10(0)->final(&da.base, d);
	alg10(0)->digest(&da.base, mil, 1000, d2);
	ck(!memcmp(d, d2, 20), "sha1 stream == oneshot");
	desc_init(&da, NULL);
	alg10(7)->init(&da.base);
	alg10(7)->update(&da.base, mil, 111);
	alg10(7)->update(&da.base, mil + 111, 1);
	alg10(7)->update(&da.base, mil + 112, 16);
	alg10(7)->update(&da.base, mil + 128, 872);
	alg10(7)->final(&da.base, d);
	alg10(7)->digest(&da.base, mil, 1000, d2);
	ck(!memcmp(d, d2, 64), "sha512 stream == oneshot");

	/* ---- final zeroizes the desc (folded by wrap_shash_stream) ---- */
	desc_init(&da, NULL);
	alg10(3)->init(&da.base);
	alg10(3)->update(&da.base, (const u8 *)"abc", 3);
	alg10(3)->final(&da.base, d);
	{
		int z = 1;
		for (i = 0; i < 104; i++)
			if (da.ctx[i]) z = 0;
		ck(z, "sha256 final zeroizes ctx");
	}

	/* ---- HMAC vectors through setkey + digest op ---- */
	tfm_init(&tfm);
	desc_init(&da, &tfm);
	alg10(1)->setkey(&tfm.base, (const u8 *)"key", 3);
	alg10(1)->digest(&da.base, (const u8 *)msg, strlen(msg), d);
	ckhex("hmac-sha1(key)", d, 20, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
	tfm_init(&tfm);
	desc_init(&da, &tfm);
	alg10(5)->setkey(&tfm.base, (const u8 *)"key", 3);
	alg10(5)->digest(&da.base, (const u8 *)msg, strlen(msg), d);
	ckhex("hmac-sha256(key)", d, 32, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
	tfm_init(&tfm);
	desc_init(&da, &tfm);
	alg10(9)->setkey(&tfm.base, (const u8 *)"key", 3);
	alg10(9)->digest(&da.base, (const u8 *)msg, strlen(msg), d);
	ckhex("hmac-sha512(key)", d, 64,
	      "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248"
	      "fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a");
	/* long key (> blocksize) is hashed first */
	{
		static u8 bigkey[131];
		memset(bigkey, 0xaa, sizeof bigkey);
		tfm_init(&tfm);
		desc_init(&da, &tfm);
		alg10(5)->setkey(&tfm.base, bigkey, 131);
		alg10(5)->digest(&da.base,
			(const u8 *)"Test Using Larger Than Block-Size Key - Hash Key First",
			54, d);
		ckhex("hmac-sha256 k131", d, 32,
		      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
	}

	/* ---- export/import round-trip, unaligned split ---- */
	desc_init(&da, NULL);
	alg10(3)->init(&da.base);
	alg10(3)->update(&da.base, mil, 500);
	alg10(3)->export(&da.base, blob);
	desc_init(&db, NULL);
	alg10(3)->import(&db.base, blob);
	alg10(3)->update(&db.base, mil + 500, 500);
	alg10(3)->final(&db.base, d);
	alg10(3)->digest(&da.base, mil, 1000, d2);
	ck(!memcmp(d, d2, 32), "sha256 export/import unaligned");

	/* ---- export_core/import_core, block-aligned split ---- */
	desc_init(&da, NULL);
	alg10(7)->init(&da.base);
	alg10(7)->update(&da.base, mil, 256);
	alg10(7)->export_core(&da.base, blob);
	desc_init(&db, NULL);
	alg10(7)->import_core(&db.base, blob);
	alg10(7)->update(&db.base, mil + 256, 744);
	alg10(7)->final(&db.base, d);
	alg10(7)->digest(&da.base, mil, 1000, d2);
	ck(!memcmp(d, d2, 64), "sha512 export_core/import_core aligned");

	/* ---- export_core/import_core, unaligned split DIVERGES (by design) ---- */
	desc_init(&da, NULL);
	alg10(3)->init(&da.base);
	alg10(3)->update(&da.base, mil, 500);
	alg10(3)->export_core(&da.base, blob);
	desc_init(&db, NULL);
	alg10(3)->import_core(&db.base, blob);
	alg10(3)->update(&db.base, mil + 500, 500);
	alg10(3)->final(&db.base, d);
	alg10(3)->digest(&da.base, mil, 1000, d2);
	ck(memcmp(d, d2, 32) != 0, "sha256 export_core unaligned diverges");

	/* ---- HMAC export/import restores ostate from the (same) key ---- */
	tfm_init(&tfm);
	desc_init(&da, &tfm);
	alg10(9)->setkey(&tfm.base, (const u8 *)"key", 3);
	alg10(9)->init(&da.base);
	alg10(9)->update(&da.base, (const u8 *)msg, 20);
	alg10(9)->export(&da.base, blob);
	desc_init(&db, &tfm);
	alg10(9)->import(&db.base, blob);
	alg10(9)->update(&db.base, (const u8 *)msg + 20, strlen(msg) - 20);
	alg10(9)->final(&db.base, d);
	tfm_init(&tfm);
	desc_init(&da, &tfm);
	alg10(9)->setkey(&tfm.base, (const u8 *)"key", 3);
	alg10(9)->digest(&da.base, (const u8 *)msg, strlen(msg), d2);
	ck(!memcmp(d, d2, 64), "hmac-sha512 export/import");

	/* ---- zero-message hashes ---- */
	ck(!memcmp(sha1_zero_message_hash,
		   "\xda\x39\xa3\xee\x5e\x6b\x4b\x0d\x32\x55\xbf\xef\x95\x60\x18\x90\xaf\xd8\x07\x09",
		   20), "sha1 zero hash const");
	desc_init(&da, NULL);
	alg10(3)->digest(&da.base, (const u8 *)"", 0, d);
	ck(!memcmp(d, sha256_zero_message_hash, 32), "sha256 zero hash == digest()");
	desc_init(&da, NULL);
	alg10(7)->digest(&da.base, (const u8 *)"", 0, d);
	ck(!memcmp(d, sha512_zero_message_hash, 64), "sha512 zero hash == digest()");

	/* ---- wrappers link and run (exact values are the diff's job) ---- */
	(void)wrap_shash_desc(0, 0);
	(void)wrap_shash_stream(3, 12345, 100, 7, 0);
	(void)wrap_shash_digest(3, 12345, 100, 0);
	(void)wrap_shash_export_import(3, 12345, 100, 0);
	(void)wrap_shash_hmac(999, 16, 12345, 100, 7, 0);
	(void)wrap_shash_zero_hashes(0);

	shash_sha1_mod_exit();
	shash_sha256_mod_exit();
	shash_sha512_mod_exit();

	if (!fails)
		printf("selftest: all checks passed\n");
	return fails;
}
