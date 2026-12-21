#include <stdio.h>
#include <stdint.h>
uint64_t wrap_jbd2_seq(int64_t, int64_t, int64_t);
#include "wrappers.c"
int main(void) {
    printf("jbd2 port selftest digest %llu\n",
           (unsigned long long)wrap_jbd2_seq(7, 1000, 3));
    return 0;
}
