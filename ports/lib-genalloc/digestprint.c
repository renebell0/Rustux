#include <stdio.h>
#include <stdint.h>
extern uint64_t wrap_genalloc(int sel, int spare);
int main(void){
    int64_t spares[] = {0, 1};
    for (int sp = 0; sp < 2; sp++) {
        for (int64_t sel = 0; sel < 64; sel++) {
            printf("sp%d s%lld %llu\n", sp, (long long)sel,
                   (unsigned long long)wrap_genalloc((int)sel, (int)spares[sp]));
        }
    }
    return 0;
}
