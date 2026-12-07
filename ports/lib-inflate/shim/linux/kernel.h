#ifndef _SHIM_LINUX_H
#define _SHIM_LINUX_H
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;
#ifndef ENOMEM
#define ENOMEM 12
#endif
#ifndef EINVAL
#define EINVAL 22
#endif
#define GFP_KERNEL 0
#define IS_ENABLED(x) 0
#define fallthrough __attribute__((fallthrough))
#define kmalloc_obj(obj) malloc(sizeof(obj))
static inline void *kmalloc(size_t n, int f) { (void)f; return malloc(n); }
static inline void kfree(const void *p) { free((void *)p); }
#endif
