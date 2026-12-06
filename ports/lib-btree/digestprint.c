#include <stdio.h>
#include <stdint.h>
int64_t wrap_btree(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4] = {{0,64,1,0},{1,40,7,0},{2,40,3,0},{3,32,11,0},{4,96,5,5},{0,128,99,0}};
    for (int i = 0; i < 6; i++)
        printf("s%d %lld\n", i, (long long)wrap_btree(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
