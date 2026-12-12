/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/clk.h> / <linux/clk-provider.h> shims.
 * CONFIG_HAVE_CLK is undefined in the harness, so clock() returns
 * "(%pC?)" (real upstream behavior for a no-clk build); the
 * declarations below only need to exist. */
#pragma once
struct clk;
struct clk_hw;
const char *__clk_get_name(const struct clk *clk);
