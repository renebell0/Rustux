// drv-main.c — argv driver for oracle.py: calls one ref_nvme.c
// function per invocation and prints the u64 result.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
uint64_t nvme_dbl(uint64_t, uint64_t, uint64_t);
uint64_t nvme_dbl_val(uint64_t, uint64_t);
uint64_t nvme_dsm_ranges(uint64_t, uint64_t);
uint64_t nvme_dsm_cmds(uint64_t);
uint64_t nvme_wz_cmds(uint64_t);
uint64_t nvme_rw_cmds(uint64_t);
uint64_t nvme_cq_decode(uint64_t);
uint64_t nvme_lbads(uint64_t);
uint64_t nvme_ioctl_kind(uint64_t);
static uint64_t A(const char *s){ return strtoull(s, 0, 0); }
int main(int argc, char **argv){
    if (argc < 2) return 2;
    const char *f = argv[1];
    uint64_t r = 0;
    if (!strcmp(f,"nvme_dbl")) r = nvme_dbl(A(argv[2]),A(argv[3]),A(argv[4]));
    else if (!strcmp(f,"nvme_dbl_val")) r = nvme_dbl_val(A(argv[2]),A(argv[3]));
    else if (!strcmp(f,"nvme_dsm_ranges")) r = nvme_dsm_ranges(A(argv[2]),A(argv[3]));
    else if (!strcmp(f,"nvme_dsm_cmds")) r = nvme_dsm_cmds(A(argv[2]));
    else if (!strcmp(f,"nvme_wz_cmds")) r = nvme_wz_cmds(A(argv[2]));
    else if (!strcmp(f,"nvme_rw_cmds")) r = nvme_rw_cmds(A(argv[2]));
    else if (!strcmp(f,"nvme_cq_decode")) r = nvme_cq_decode(A(argv[2]));
    else if (!strcmp(f,"nvme_lbads")) r = nvme_lbads(A(argv[2]));
    else if (!strcmp(f,"nvme_ioctl_kind")) r = nvme_ioctl_kind(A(argv[2]));
    else return 3;
    printf("%llu\n", (unsigned long long)r);
    return 0;
}
