#include <stdio.h>
#include <stdint.h>
int64_t wrap_errname(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4]={{0,1,1,0},{1,1,2,0},{2,1,3,0},{0,2,7,0},{1,2,11,0},{2,2,13,0},{0,1,65535,0},{2,1,-1,0},{1,1,12345,0},{2,2,777,0},{0,1,4294967295,0},{2,1,2147483647,0}};
    for(int i=0;i<12;i++)
        printf("s%d %lld\n", i, (long long)wrap_errname(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
