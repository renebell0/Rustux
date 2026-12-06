#include <stdio.h>
#include <stdint.h>
int64_t wrap_errseq(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4] = {{0,32,1,3},{1,64,7,1},{2,16,3,2},{3,96,11,3},{4,48,5,0},{5,127,99,3}};
    for (int i = 0; i < 6; i++)
        printf("s%d %lld\n", i, (long long)wrap_errseq(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
