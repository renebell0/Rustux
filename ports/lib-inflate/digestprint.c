#include <stdio.h>
#include <stdint.h>
extern int64_t wrap_inflate(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t spares[] = {0, 1};
    for (int sp = 0; sp < 2; sp++) {
        for (int64_t sel = 0; sel < 64; sel++) {
            printf("sp%d s%lld %lld\n", sp, (long long)sel, (long long)wrap_inflate(sel, 64, 12345 + sel, spares[sp]));
        }
    }
    return 0;
}
