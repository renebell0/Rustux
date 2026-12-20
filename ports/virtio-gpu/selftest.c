#include <stdio.h>
#include <stdint.h>
uint64_t wrap_vgpu_seq(int64_t,int64_t,int64_t);
uint64_t wrap_drm_auth_seq(int64_t,int64_t,int64_t);
uint64_t wrap_prime_seq(int64_t,int64_t,int64_t);
int main(void){printf("vgpu selftest digest %llu auth %llu\n",(unsigned long long)wrap_vgpu_seq(648,512,7),(unsigned long long)wrap_drm_auth_seq(661,512,7)); printf("prime selftest digest %llu\n",(unsigned long long)wrap_prime_seq(677,512,7)); return 0;}
