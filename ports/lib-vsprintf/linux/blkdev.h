/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/blkdev.h> shim.
 * CONFIG_BLOCK is undefined in the harness, so bdev_name() is not
 * compiled; this header only needs to exist. */
#pragma once
struct block_device;
struct gendisk;
