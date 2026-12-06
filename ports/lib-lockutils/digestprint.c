#include <stdio.h>
#include <stdint.h>
int64_t wrap_lockutils(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4]={{0,10,1,0},{1,9,2,0},{2,16,3,0},{3,31,7,0},{3,31,12345,0},{0,5,9,0},{2,16,77,50},{3,30,-1,25},{2,8,255,100},{1,7,42,0}};
    for(int i=0;i<10;i++)
        printf("s%d %lld\n", i, (long long)wrap_lockutils(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
