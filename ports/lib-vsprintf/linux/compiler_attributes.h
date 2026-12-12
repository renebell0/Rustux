/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/compiler_attributes.h> shim.
 * Only the attributes vsprintf.c (v7.4-rc3) actually uses. The __diag_*
 * family is a no-op here: the harness compiles with -w, diagnostics
 * are not part of the recorded behavior. */
#pragma once

#define __printf(a, b)		__attribute__((format(printf, a, b)))
#define __scanf(a, b)		__attribute__((format(scanf, a, b)))
#define __malloc		__attribute__((__malloc__))
#define __packed		__attribute__((packed))
#define __aligned(x)		__attribute__((aligned(x)))
#define __must_check		__attribute__((warn_unused_result))
#define __always_inline	__inline __attribute__((__always_inline__))
#define __diag_push(...)
#define __diag_pop(...)
#define __diag_ignore(...)
#define __diag_error(...)
#define __diag_warn(...)
