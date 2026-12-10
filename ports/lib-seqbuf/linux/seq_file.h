#pragma once
/* linux/seq_file.h shim: the buffer triple seq_write() needs, the
 * seq_mangle_path()/d_path() declarations seq_buf.c needs, and the
 * path model seq_buf_path() is verified against.
 *
 * struct seq_file is the real buffer triple (buf/size/count); the full
 * kernel struct also carries lock/op/file/version/index/private, none
 * of which seq_write() observes.
 *
 * struct path is the MODEL for seq_buf_path(): the real d_path() walks
 * dentries/VFS to resolve (mnt, dentry) into an absolute path — that
 * walk is another unit's job. The harness supplies the already-resolved
 * absolute path string, and the d_path() model in seq_file.c places it
 * end-anchored in the buffer exactly as __d_path() does, or returns
 * ERR_PTR(-ENAMETOOLONG) when it does not fit — the only two outcomes
 * seq_buf_path() can observe. */
#include <linux/types.h>
#include <linux/compiler.h>

struct seq_file {
	char *buf;
	size_t size;
	size_t count;
};

struct path {
	const char *str; /* already-resolved absolute path, NUL-terminated */
};

int seq_write(struct seq_file *seq, const void *data, size_t len);
char *d_path(const struct path *path, char *buf, int buflen);
char *seq_mangle_path(char *s, const char *p, const char *esc);
