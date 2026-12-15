#include <stdio.h>
#include <stdint.h>
uint64_t wrap_vgpu_seq(int64_t,int64_t,int64_t);
int main(void){printf("vgpu selftest digest %llu\n",(unsigned long long)wrap_vgpu_seq(648,512,7));return 0;}
