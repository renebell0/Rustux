#include <stdio.h>
#include <stdint.h>
extern uint64_t wrap_rwsem_directed(int64_t, int64_t, int64_t);
extern uint64_t wrap_rwsem_fuzz(int64_t, int64_t, int64_t);
int main(void) {
    const char *names[] = {"rdmulti","wrexcl","phasefair","rdstream","handoffdemand","handoffhonor","downgrade","wrsteal","abortwr","abortrd","emptyqread","rtwriter","fuzz"};
    for (int i = 0; i < 13; i++)
        printf("%s %016lx\n", names[i], wrap_rwsem_directed(0, 0, i));
    printf("fuzzseed %016lx\n", wrap_rwsem_fuzz(12345, 100, 54321));
    return 0;
}
