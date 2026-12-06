#include <stdio.h>
#include <stdint.h>
int64_t wrap_dql(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4]={{0,10,1,0},{1,8,2,30},{2,10,3,0},{3,20,7,0},{3,20,12345,64},{0,6,9,0},{1,12,77,128},{3,25,-1,200},{2,8,255,0},{3,30,42,32},{1,8,100,0},{3,20,65535,255}};
    for(int i=0;i<12;i++)
        printf("s%d %lld\n", i, (long long)wrap_dql(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
