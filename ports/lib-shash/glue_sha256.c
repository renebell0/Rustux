/* Accessor TU for the vendored crypto/sha256.c glue (crypto/sha256.inc).
 *
 * Same shape as glue_sha1.c: the glue file's `algs[]` table (sha224,
 * sha256, hmac(sha224), hmac(sha256)) is static to the file; the ops are
 * reached through the table's function pointers, and the table is
 * exposed read-only here.  The mod_init wrapper proves the
 * reconstructed module boilerplate (see crypto/sha256.inc) registers
 * cleanly.
 */
#include <crypto/internal/hash.h>
#include <linux/kernel.h>

#pragma GCC visibility push(hidden)
#include "crypto/sha256.inc"
#pragma GCC visibility pop

const struct shash_alg *shash_sha256_algs(unsigned int *count)
{
	*count = ARRAY_SIZE(algs);
	return algs;
}

int shash_sha256_mod_init(void)
{
	return crypto_sha256_mod_init();
}

void shash_sha256_mod_exit(void)
{
	crypto_sha256_mod_exit();
}
