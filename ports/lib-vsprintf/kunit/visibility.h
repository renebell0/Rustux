/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <kunit/visibility.h> shim. */
#pragma once
#include <linux/export.h>
#define VISIBLE_IF_KUNIT
#define EXPORT_SYMBOL_IF_KUNIT(sym)	EXPORT_SYMBOL(sym)
