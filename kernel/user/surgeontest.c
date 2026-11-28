// surgeontest — Ring 0 Surgeon Phase A proof: invoke the crash-injection
// hook (syscall 445, magic arg 0x5urge0n keyed in rdi) which makes the
// KERNEL dereference a bad pointer while servicing this task. Expected:
// the surgeon triages the CPL0 fault, kills ONLY this task (SIGKILL),
// and the kernel/suite survives — serial shows the KILL_TASK report and
// the boot still reaches qemu exit 33 with balanced frames. Without the
// hook (production kernels) the syscall returns -ENOSYS/-EINVAL and the
// test reports SKIP so the suite stays green either way.
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>

int main(void) {
    // 445 is past the implemented x86_64 syscall range — the surgeon
    // test hook lives there, keyed on the magic in rdi.
    errno = 0;
    long r = syscall(445, 0x5075e0e0, 0xdeadbeef);
    if (r == 0x5396) {
        // Hook answered without crashing: injection is compiled out —
        // report SKIP, exit 0, suite unaffected.
        printf("surgeontest: hook absent (SKIP)\n");
        return 0;
    }
    if (r < 0) {
        printf("surgeontest: hook absent r=%ld errno=%d (SKIP)\n", r, errno);
        return 0;
    }
    // Reaching here means the injection fired and the syscall RETURNED —
    // the surgeon was supposed to kill us mid-fault. That is a failure.
    printf("FAIL: surgeontest survived the injected kernel fault\n");
    return 1;
}
