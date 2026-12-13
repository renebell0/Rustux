/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/errname.h> shim.
 * errname() is provided by errname.c (port-local table generated from
 * the upstream errno headers, same file as ports/lib-errname). */
#pragma once
#include <linux/errno.h>
const char *errname(int err);
