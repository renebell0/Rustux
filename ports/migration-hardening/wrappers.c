/* rust-anything bridge unit for the run-593 migration predicates.
 * Thin C-ABI wrappers over the same decision logic as ref_mig.c
 * (the independent reference) and klib/src/mig.rs (the kernel
 * port). `rust-anything record` generates cases against these;
 * `diff` replays them against rust/mig-rs/src/port.rs; `gate`
 * requires 100%. Returns are u64-encoded: affine/must_park are
 * 0/1, tick is 0=ResumeCur 1=ParkIdle 2=SwitchLocal, kick is the
 * cpu or UINT64_MAX when no kick is owed (running_cpu -1 input).
 */
#include <stdint.h>

static int mig_affine(uint64_t mask, uint32_t cpu)
{
	return cpu < 64 && (mask & (1ULL << cpu)) != 0;
}

uint64_t wrap_mig_affine(uint64_t mask, uint64_t cpu)
{
	return (uint64_t)mig_affine(mask, (uint32_t)cpu);
}

uint64_t wrap_mig_tick(uint64_t mask, uint64_t cpu, uint64_t runnable,
		       uint64_t local_pick)
{
	if (local_pick)
		return 2;
	if (runnable && mig_affine(mask, (uint32_t)cpu))
		return 0;
	return 1;
}

uint64_t wrap_mig_kick(uint64_t new_mask, int64_t running_cpu)
{
	if (running_cpu >= 0 && !mig_affine(new_mask, (uint32_t)running_cpu))
		return (uint64_t)running_cpu;
	return UINT64_MAX;
}
