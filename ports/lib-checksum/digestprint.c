#include <stdio.h>
#include <stdint.h>
int64_t wrap_checksum(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4]={{0,1,1,0},{1,1,2,0},{2,1,3,0},{3,1,4,0},{4,1,5,0},{0,2,7,0},{1,2,11,0x12345678},{2,2,13,0},{3,2,17,0},{4,2,19,0},{4,1,65535,0},{4,1,-1,0xAB}};
    for(int i=0;i<12;i++)
        printf("s%d %lld\n", i, (long long)wrap_checksum(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
