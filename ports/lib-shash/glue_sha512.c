/* Accessor TU for the vendored crypto/sha512.c glue (crypto/sha512.inc).
 *
 * Same shape as glue_sha1.c: the glue file's `algs[]` table (sha384,
 * sha512, hmac(sha384), hmac(sha512)) is static to the file; the ops are
 * reached through the table's function pointers, and the table is
 * exposed read-only here.  The mod_init wrapper proves the
 * reconstructed tail + module boilerplate (see crypto/sha512.inc)
 * registers cleanly; the selftest drives HMAC-SHA512 through the table.
 */
#include <crypto/internal/hash.h>
#include <linux/kernel.h>

#pragma GCC visibility push(hidden)
#include "crypto/sha512.inc"
#pragma GCC visibility pop

const struct shash_alg *shash_sha512_algs(unsigned int *count)
{
	*count = ARRAY_SIZE(algs);
	return algs;
}

int shash_sha512_mod_init(void)
{
	return crypto_sha512_mod_init();
}

void shash_sha512_mod_exit(void)
{
	crypto_sha512_mod_exit();
}
