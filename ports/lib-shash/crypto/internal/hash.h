/* Minimal <crypto/internal/hash.h> shim for the lib-shash harness.
 *
 * Upstream this header carries the whole crypto API (crypto_alloc_shash,
 * the tfm/desc lifecycle, the shash_alg registry).  This rung ports only
 * the registration glue in crypto/sha1.c / crypto/sha256.c /
 * crypto/sha512.c, so the shim models exactly what the glue touches:
 *
 *   - struct crypto_shash: the tfm; its ctx area holds the prepared HMAC
 *     key (cra_ctxsize bytes).  crypto_shash_ctx() returns it.
 *   - struct shash_desc: the per-operation descriptor; tfm points at the
 *     tfm above, __ctx points at the desc ctx area (descsize bytes).
 *     shash_desc_ctx() returns it.  Upstream shash_desc_ctx() is
 *     `desc + 1` past a real header; here the harness owns the layout,
 *     so the pointer is stored explicitly.
 *   - struct shash_alg / struct crypto_alg: the descriptor fields the
 *     glue initializes (designated initializers), with the exact op
 *     signatures the glue assigns.
 *   - crypto_register_shashes() / crypto_unregister_shashes(): the
 *     registration entry points.  The harness registry is the algs[]
 *     table itself (exposed via glue_sha*.c accessors); register just
 *     records the call and returns 0, mirroring a successful load.
 *
 * static_assert: the glue uses it bare; define it onto _Static_assert
 * (C11) so no <assert.h> include is needed.
 */
#pragma once

#include <linux/types.h>

#ifndef static_assert
#define static_assert _Static_assert
#endif

struct crypto_shash {
	void *ctx;
};

struct shash_desc {
	struct crypto_shash *tfm;
	void *__ctx;
};

static inline void *shash_desc_ctx(struct shash_desc *desc)
{
	return desc->__ctx;
}

static inline void *crypto_shash_ctx(struct crypto_shash *tfm)
{
	return tfm->ctx;
}

/* crypto_alg: only the cra_* fields the glue's designated initializers
 * set.  cra_priority is unsigned int upstream; cra_module is a module
 * pointer (THIS_MODULE, NULL here). */
struct crypto_alg {
	const char *cra_name;
	const char *cra_driver_name;
	unsigned int cra_priority;
	unsigned int cra_blocksize;
	unsigned int cra_ctxsize;
	void *cra_module;
};

struct shash_alg {
	struct crypto_alg base;
	unsigned int digestsize;
	int (*setkey)(struct crypto_shash *tfm, const u8 *key,
		      unsigned int keylen);
	int (*init)(struct shash_desc *desc);
	int (*update)(struct shash_desc *desc, const u8 *data,
		      unsigned int len);
	int (*final)(struct shash_desc *desc, u8 *out);
	int (*digest)(struct shash_desc *desc, const u8 *data,
		      unsigned int len, u8 *out);
	int (*export)(struct shash_desc *desc, void *out);
	int (*import)(struct shash_desc *desc, const void *in);
	int (*export_core)(struct shash_desc *desc, void *out);
	int (*import_core)(struct shash_desc *desc, const void *in);
	unsigned int descsize;
	unsigned int statesize;
};

/* Registration stub: records the call, always succeeds.  The real
 * registry in a kernel is crypto/shash.c; this rung's registry is the
 * algs[] table the glue files define (see glue_sha*.c). */
static int __shash_registered_algs;
static const struct shash_alg *__shash_registered_table;

static inline int crypto_register_shashes(struct shash_alg *algs,
					  unsigned int count)
{
	__shash_registered_table = algs;
	__shash_registered_algs += (int)count;
	return 0;
}

static inline void crypto_unregister_shashes(struct shash_alg *algs,
					     unsigned int count)
{
	(void)algs;
	__shash_registered_algs -= (int)count;
}
