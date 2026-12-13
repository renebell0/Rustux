/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <asm/page.h> shim (x86-64). */
#pragma once
#define PAGE_SHIFT	12
#define PAGE_SIZE	(1UL << PAGE_SHIFT)
#define PAGE_MASK	(~(PAGE_SIZE - 1))
