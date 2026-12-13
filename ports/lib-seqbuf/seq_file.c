// SPDX-License-Identifier: GPL-2.0
/*
 * seq_file.c — the helpers seq_buf_print_seq() and seq_buf_path() need.
 *
 * seq_write() and seq_mangle_path() are verbatim from fs/seq_file.c
 * (v7.4-rc3 base; verified against current mainline — the strict `<`
 * in seq_write is upstream, not a typo: an exact fill overflows, the
 * seq_file buffer always keeps one byte spare).
 *
 * d_path() is a MODEL, not the VFS walk: the real __d_path() resolves
 * (mnt, dentry) into an absolute path by walking dentries backwards.
 * The harness supplies the already-resolved path string in struct
 * path, and the model reproduces the only two outcomes seq_buf_path()
 * can observe: the path placed end-anchored in the buffer (NUL at
 * buf[buflen-1], pointer at the first character), or
 * ERR_PTR(-ENAMETOOLONG) when it does not fit.
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/seq_file.h>
#include <linux/string.h>

static void seq_set_overflow(struct seq_file *m)
{
	m->count = m->size;
}

/**
 * seq_write - write data into the seq_file buffer
 * @seq: the seq_file handle
 * @data: the data to write
 * @len: the number of bytes to write
 *
 * Returns 0 on success, -1 on overflow (and marks the seq_file
 * overflowed, so the reader grows the buffer and retries).
 */
int seq_write(struct seq_file *seq, const void *data, size_t len)
{
	if (seq->count + len < seq->size) {
		memcpy(seq->buf + seq->count, data, len);
		seq->count += len;
		return 0;
	}
	seq_set_overflow(seq);
	return -1;
}
EXPORT_SYMBOL(seq_write);

/**
 * seq_mangle_path - mangle and copy path to buffer beginning
 * @s: buffer start
 * @p: beginning of path in above buffer
 * @esc: set of characters that need escaping
 *
 * Copy the path from @p to @s, replacing each occurrence of a
 * character from @esc with its usual octal escape (\ooo). The copy
 * runs forwards, so an escape may only be written while four bytes
 * still fit before the unread input (s + 4 <= p). Returns a pointer
 * past the last written character in @s, or NULL in case of failure
 * (the path ran out of room to expand into).
 */
char *seq_mangle_path(char *s, const char *p, const char *esc)
{
	while (s <= p) {
		char c = *p++;
		if (!c) {
			return s;
		} else if (!strchr(esc, c)) {
			*s++ = c;
		} else if (s + 4 > p) {
			break;
		} else {
			*s++ = '\\';
			*s++ = '0' + ((c & 0300) >> 6);
			*s++ = '0' + ((c & 070) >> 3);
			*s++ = '0' + (c & 07);
		}
	}
	return NULL;
}
EXPORT_SYMBOL(seq_mangle_path);

/*
 * d_path() MODEL (see the header note): place the resolved path
 * end-anchored — the string's NUL lands at buf[buflen-1], exactly as
 * __d_path() leaves it — and return a pointer at its first character.
 * A NULL/empty model path is the empty string (the harness never
 * passes a NULL path; the real d_path() would dereference it).
 */
char *d_path(const struct path *path, char *buf, int buflen)
{
	const char *str = (path && path->str) ? path->str : "";
	size_t len = strlen(str) + 1; /* including the NUL */

	if (buflen <= 0 || len > (size_t)buflen)
		return ERR_PTR(-ENAMETOOLONG);
	return memcpy(buf + buflen - len, str, len);
}
