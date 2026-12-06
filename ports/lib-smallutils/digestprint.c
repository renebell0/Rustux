#include <stdio.h>
#include <stdint.h>
int64_t wrap_bsearch(int64_t,int64_t,int64_t,int64_t);
int64_t wrap_bcd(int64_t,int64_t,int64_t,int64_t);
int64_t wrap_bitrev(int64_t,int64_t,int64_t,int64_t);
int64_t wrap_base64(int64_t,int64_t,int64_t,int64_t);
int main(void){
    int64_t sels[][4] = {
        {0,32,1,0},{1,32,7,0},{2,16,3,0},{3,40,11,0},{4,0,5,0},{5,63,99,0},
    };
    for (int i = 0; i < 6; i++)
        printf("bsearch_%d %lld\n", i, (long long)wrap_bsearch(sels[i][0],sels[i][1],sels[i][2],sels[i][3]));
    printf("bcd %lld\n", (long long)wrap_bcd(0,0,0,0));
    printf("bitrev %lld\n", (long long)wrap_bitrev(0,0,0,0));
    int64_t bs[][4] = {{0,60,1,1},{1,61,0,2},{0,64,3,3},{1,1,2,4},{0,0,1,5},{1,127,0,6}};
    for (int i = 0; i < 6; i++)
        printf("base64_%d %lld\n", i, (long long)wrap_base64(bs[i][0],bs[i][1],bs[i][2],bs[i][3]));
    return 0;
}
