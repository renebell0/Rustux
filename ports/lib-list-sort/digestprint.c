#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
uint64_t wrap_listsort_directed(int64_t, int64_t, int64_t);
uint64_t wrap_listsort_fuzz(int64_t, int64_t, int64_t);
int main(int argc, char **argv) {
    if (argc >= 2 && argv[1][0] == 's') {
        int i = argc >= 3 ? atoi(argv[2]) : 0;
        printf("scen%d %016lx\n", i, wrap_listsort_directed(0, 0, i));
    } else if (argc >= 4) {
        printf("fuzz %016lx\n", wrap_listsort_fuzz(atol(argv[2]), atol(argv[3]), atol(argv[2]) + 5));
    }
    return 0;
}
