/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/build_bug.h> shim. */
#pragma once
#include <linux/compiler.h>
#define static_assert _Static_assert
#define BUILD_BUG_ON(cond)	((void)sizeof(char[1 - 2 * !!(cond)]))
#define BUILD_BUG_ON_MSG(cond, msg) BUILD_BUG_ON(cond)
#define BUILD_BUG_ON_ZERO(e)	(0)
