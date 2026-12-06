/* Extraction: lib/argv_split.c — count_argc + argv_split in-place splitter.
 * Allocator/gfp machinery distilled: caller passes the mutable buffer;
 * kstrndup(str, KMALLOC_MAX_SIZE-1) collapses to the caller duplicating str. */
#ifndef ARGV_CORE_C
#define ARGV_CORE_C
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* kernel isspace: ' ', \t, \n, \v, \f, \r */
static bool isspace_c(int c) {
    return c == ' ' || (c >= '\t' && c <= '\r');
}
static int count_argc(const char *str) {
    int count = 0;
    bool was_space;
    for (was_space = true; *str; str++) {
        if (isspace_c(*str)) {
            was_space = true;
        } else if (was_space) {
            was_space = false;
            count++;
        }
    }
    return count;
}
/* verbatim split pass: overwrites whitespace with NULs, records arg pointers.
 * Model: offs[] receives arg-start byte offsets into buf (NULL-terminated out). */
static int argv_split_core(char *buf, int *offs, int maxargs) {
    bool was_space;
    char *base = buf;
    int na = 0;
    for (was_space = true; *buf; buf++) {
        if (isspace_c(*buf)) {
            was_space = true;
            *buf = 0;
        } else if (was_space) {
            was_space = false;
            if (na < maxargs)
                offs[na] = (int)(buf - base);
            na++;                       /* count all args even if offs full */
        }
    }
    return na;
}
#endif
