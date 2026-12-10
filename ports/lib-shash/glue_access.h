/* Accessors for the three shash glue tables (see glue_sha*.c). */
#pragma once

#include <crypto/internal/hash.h>

const struct shash_alg *shash_sha1_algs(unsigned int *count);
const struct shash_alg *shash_sha256_algs(unsigned int *count);
const struct shash_alg *shash_sha512_algs(unsigned int *count);

int shash_sha1_mod_init(void);
int shash_sha256_mod_init(void);
int shash_sha512_mod_init(void);

void shash_sha1_mod_exit(void);
void shash_sha256_mod_exit(void);
void shash_sha512_mod_exit(void);
