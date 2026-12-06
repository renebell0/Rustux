#include <stdio.h>
#include <stdint.h>
int64_t wrap_cmdline(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4]={{0,20,1,0},{1,20,2,0},{2,20,3,0},{3,20,4,0},{4,6,5,0},{5,13,6,0},{6,63,7,0},{6,63,12345,0},{0,4,9,0},{3,10,77,0},{5,5,42,0},{6,127,255,0},{1,10,INT64_MAX,0},{6,31,-1,0}};
    for(int i=0;i<14;i++)
        printf("s%d %lld\n", i, (long long)wrap_cmdline(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
