#!/bin/bash
# Record perf_event ABI ground truth from this host. The live oracle
# (open a sampling event, mmap the ring, dump records) does NOT run
# here: perf_event_open returns EACCES (perf_event_paranoid=4,
# read-only sysctl). What IS recorded: the uapi header offsets and
# constants, plus the failed live attempt as provenance.
# Run: ./record-host.sh > host-record.txt
set -u
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
echo "host: $(uname -a)"
echo "perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)"
echo "--- live oracle attempt ---"
cat > "$D/pe-mini.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
int main(int argc, char **argv) {
    struct perf_event_attr a; memset(&a, 0, sizeof(a));
    a.type = PERF_TYPE_SOFTWARE; a.size = sizeof(a);
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 1000000; a.sample_type = PERF_SAMPLE_IP;
    if (argc > 1 && argv[1][0] == 'k') { a.exclude_kernel = 1; a.exclude_hv = 1; }
    long fd = syscall(__NR_perf_event_open, &a, 0, -1, -1, 0);
    printf("mode=%s fd=%ld errno=%d (%s)\n", argc>1?argv[1]:"plain", fd, errno, strerror(errno));
    return 0;
}
EOF
gcc -O2 -o "$D/pe-mini" "$D/pe-mini.c"
"$D/pe-mini" plain
"$D/pe-mini" k
echo "--- uapi offsets (linux/perf_event.h) ---"
cat > "$D/off.c" <<'EOF'
#include <stdio.h>
#include <stddef.h>
#include <linux/perf_event.h>
int main(){
 printf("mmap_page size=%zu data_head=%zu data_tail=%zu data_offset=%zu data_size=%zu aux_head=%zu\n",
  sizeof(struct perf_event_mmap_page),
  offsetof(struct perf_event_mmap_page, data_head),
  offsetof(struct perf_event_mmap_page, data_tail),
  offsetof(struct perf_event_mmap_page, data_offset),
  offsetof(struct perf_event_mmap_page, data_size),
  offsetof(struct perf_event_mmap_page, aux_head));
 printf("attr size=%zu wakeup_events=%zu bp_type=%zu clockid=%zu sig_data=%zu config3=%zu\n",
  sizeof(struct perf_event_attr),
  offsetof(struct perf_event_attr, wakeup_events),
  offsetof(struct perf_event_attr, bp_type),
  offsetof(struct perf_event_attr, clockid),
  offsetof(struct perf_event_attr, sig_data),
  offsetof(struct perf_event_attr, config3));
 printf("SAMPLE_IP=%llx TID=%llx TIME=%llx ADDR=%llx ID=%llx STREAM_ID=%llx CPU=%llx PERIOD=%llx CALLCHAIN=%llx RAW=%llx\n",
  (unsigned long long)PERF_SAMPLE_IP, (unsigned long long)PERF_SAMPLE_TID,
  (unsigned long long)PERF_SAMPLE_TIME, (unsigned long long)PERF_SAMPLE_ADDR,
  (unsigned long long)PERF_SAMPLE_ID, (unsigned long long)PERF_SAMPLE_STREAM_ID,
  (unsigned long long)PERF_SAMPLE_CPU, (unsigned long long)PERF_SAMPLE_PERIOD,
  (unsigned long long)PERF_SAMPLE_CALLCHAIN, (unsigned long long)PERF_SAMPLE_RAW);
 printf("RECORD SAMPLE=%d LOST=%d MMAP=%d COMM=%d EXIT=%d THROTTLE=%d UNTHROTTLE=%d FORK=%d READ=%d\n",
  PERF_RECORD_SAMPLE, PERF_RECORD_LOST, PERF_RECORD_MMAP, PERF_RECORD_COMM,
  PERF_RECORD_EXIT, PERF_RECORD_THROTTLE, PERF_RECORD_UNTHROTTLE, PERF_RECORD_FORK, PERF_RECORD_READ);
 printf("MISC_USER=%d MISC_KERNEL=%d MISC_EXACT=%x\n", PERF_RECORD_MISC_USER, PERF_RECORD_MISC_KERNEL, PERF_RECORD_MISC_EXACT_IP);
 printf("IOC ENABLE=%#lx DISABLE=%#lx REFRESH=%#lx RESET=%#lx PERIOD=%#lx SET_OUTPUT=%#lx ID=%#lx PAUSE_OUTPUT=%#lx\n",
  (unsigned long)PERF_EVENT_IOC_ENABLE, (unsigned long)PERF_EVENT_IOC_DISABLE,
  (unsigned long)PERF_EVENT_IOC_REFRESH, (unsigned long)PERF_EVENT_IOC_RESET,
  (unsigned long)PERF_EVENT_IOC_PERIOD, (unsigned long)PERF_EVENT_IOC_SET_OUTPUT,
  (unsigned long)PERF_EVENT_IOC_ID, (unsigned long)PERF_EVENT_IOC_PAUSE_OUTPUT);
 return 0;
}
EOF
gcc -O2 -o "$D/off" "$D/off.c"
"$D/off"
