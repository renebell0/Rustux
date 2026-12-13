/* Independent C reference for the run-593 migration predicates.
 * Written from the Linux semantics (kernel/sched/core.c):
 * a task may only run on a cpu in its cpus_allowed mask; the tick
 * and yield paths must park the cpu instead of resuming a Runnable
 * task outside its mask; sched_setaffinity kicks the cpu a running
 * task is stranded on. This is NOT copied from the kernel tree
 * (~/linux-ref does not exist on this machine); the Rust side in
 * klib/src/mig.rs was written from the same semantics, and
 * diff.py requires the two to agree on every generated case.
 *
 * Input (stdin, one case per line):
 *   mask_hex cpu runnable local_pick running_cpu
 *   running_cpu is -1 when the target runs nowhere.
 * Output (stdout, one line per case):
 *   affine must_park tick stranded
 *   tick: 0=ResumeCur 1=ParkIdle 2=SwitchLocal; stranded: -1 or cpu.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static int affine(uint64_t mask, uint32_t cpu)
{
	return cpu < 64 && (mask & (1ULL << cpu)) != 0;
}

static int must_park(uint64_t mask, uint32_t cpu)
{
	return !affine(mask, cpu);
}

/* 0=ResumeCur 1=ParkIdle 2=SwitchLocal */
static int tick_action(int runnable, uint64_t mask, uint32_t cpu, int local_pick)
{
	if (local_pick)
		return 2;
	if (runnable && affine(mask, cpu))
		return 0;
	return 1;
}

static long stranded_kick(uint64_t new_mask, long running_cpu)
{
	if (running_cpu >= 0 && must_park(new_mask, (uint32_t)running_cpu))
		return running_cpu;
	return -1;
}

int main(void)
{
	char line[256];
	while (fgets(line, sizeof(line), stdin)) {
		uint64_t mask;
		uint32_t cpu;
		int runnable, local_pick;
		long running_cpu;
		if (sscanf(line, "%llx %u %d %d %ld",
			    (unsigned long long *)&mask, &cpu,
			    &runnable, &local_pick, &running_cpu) != 5)
			continue;
		printf("%d %d %d %ld\n",
		       affine(mask, cpu),
		       must_park(mask, cpu),
		       tick_action(runnable, mask, cpu, local_pick),
		       stranded_kick(mask, running_cpu));
	}
	return 0;
}
