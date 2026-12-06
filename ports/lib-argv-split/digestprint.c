#include <stdio.h>
#include <stdint.h>
int64_t wrap_argv(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t a[][4] = {{0,16,1,0},{0,8,7,0},{1,33,3,0},{1,50,11,0},{1,16,5,0},{1,48,99,0}};
    for (int i = 0; i < 6; i++)
        printf("s%d %lld\n", i, (long long)wrap_argv(a[i][0],a[i][1],a[i][2],a[i][3]));
    return 0;
}
