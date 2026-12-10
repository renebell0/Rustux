/* Accessor TU for the vendored crypto/sha1.c glue (crypto/sha1.inc).
 *
 * The glue file's `algs[]` table and its crypto_sha1_* ops are static
 * to the file, exactly as upstream; the ops are reached through the
 * table's function pointers, and the table itself is exposed read-only
 * here so wrappers.c / selftest.c can drive all 10 algs uniformly.
 * The mod_init/mod_exit wrappers prove the registration entry points
 * return 0.  The glue is a .inc (not .c) so rust-anything's record
 * compile set — every root .c — does not compile it twice (see
 * lib-inflate's amalgamation lesson); it is compiled exactly once,
 * here, under hidden visibility like lib-sha's wrappers.
 */
#include <crypto/internal/hash.h>
#include <linux/kernel.h>

#pragma GCC visibility push(hidden)
#include "crypto/sha1.inc"
#pragma GCC visibility pop

const struct shash_alg *shash_sha1_algs(unsigned int *count)
{
	*count = ARRAY_SIZE(algs);
	return algs;
}

int shash_sha1_mod_init(void)
{
	return crypto_sha1_mod_init();
}

void shash_sha1_mod_exit(void)
{
	crypto_sha1_mod_exit();
}
