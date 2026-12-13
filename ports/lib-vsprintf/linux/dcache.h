/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/dcache.h> shim.
 * Only the dentry/path/file shapes vsprintf.c (v7.4-rc3) touches:
 * dentry_name() walks d_parent/d_name, file_dentry_name() follows
 * f_path.dentry. struct file / struct path live in linux/fs.h and
 * linux/path.h upstream; they are defined here because vsprintf.c
 * reaches them through this header (fs.h only forward-declares
 * struct file in the harness). */
#pragma once
#include <linux/types.h>
#include <linux/rcupdate.h>

struct qstr {
	union {
		struct {
			u32 hash;
			u32 len;
		};
		u64 hash_len;
	};
	const unsigned char *name;
};

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
};

struct vfsmount;
struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
};

struct file {
	struct path f_path;
};

extern char *d_path(const struct path *path, char *buf, int buflen);
