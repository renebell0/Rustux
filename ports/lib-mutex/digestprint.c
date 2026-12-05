#include <stdio.h>
#include <stdint.h>
extern uint64_t wrap_mutex_directed(int64_t, int64_t, int64_t);
extern uint64_t wrap_mutex_fuzz(int64_t, int64_t, int64_t);
int main(void) {
    const char *names[] = {"basic","contend2","fifo3","handoff","abort_tail","abort_sole","trylock_race","wake_nonblocked","barge_window","relock_same","deep_queue","abort_head","fuzz"};
    for (int i = 0; i < 13; i++)
        printf("%s %016lx\n", names[i], wrap_mutex_directed(0, 0, i));
    printf("fuzzseed %016lx\n", wrap_mutex_fuzz(12345, 100, 54321));
    return 0;
}
