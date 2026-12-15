# Ring 0 Surgeon — kernel self-recovery

Status: **Phases A–D complete as of run-655** (deterministic cut
run-647; patch-byte validation + host channel run-655). Phase A (run-607): fault-context capture,
CrashRecord v2, counters at `/proc/sys/kernel/surgeon`. Phases B
and C landed earlier than this doc's schedule (runs 88–90 plus the
cross-site fuzz harness): the x86-64 length decoder
(`klib/src/x86dec.rs`), SKIP/PATCH on whitelisted stores, and the
`/dev/surgeon` verdict channel with byte-exact policy rules.
Run-647 closed the remaining deterministic gaps: honest poll/epoll
readiness on the channel (POLLIN iff a record is unread, deferred
wake from the exception path), the explicit KILL deny verdict
(action 0, overrides even an armed one-shot mode), and the real
dumb policy daemon `/sbin/surgeond` (poll + CrashRecord v2 +
`--action`/`--policy`/`--once`). Run-655 closed the rest of Phase D without faking a model:
externally proposed patch bytes are validated in kernel before
they may touch `.text` (op-7 channel command, install-time +
apply-time re-validation), `surgeond` proposes deterministic
patch bytes itself (`--action patch-bytes`) and can forward each
CrashRecord to a host agent over a serial/virtio-console transport
(`--host /dev/hvc0`, verdict line back with timeout and local
fallback). A quantized model remains a possible future verdict
source behind the same validated channel — it is now safe to
plug one in, because its bytes are untrusted input like any
other proposer's. This doc references
external work we are adapting the *idea* from, not the code.

Inspired by **Ring -1 Kernel Surgeon**
([llm.asm/04-ring1-kernel-surgeon](https://github.com/alesha-pro/llm.asm/tree/main/04-ring1-kernel-surgeon),
MIT — a bare-metal AMD SVM hypervisor that catches Linux's fatal
exceptions from below, decides a machine-code patch with an embedded
LLM, writes it into guest RAM, and resumes via `VMRUN`) and the
author's write-up at
[x.com/superalesha/status/2126420450737610808](https://x.com/superalesha/status/2126420450737610808).

## Why Rustux does it differently — and easier

They needed a hypervisor because the guest kernel is *unmodified*
third-party code: catching the fault required `#VMEXIT`, reading
guest `.text` required NPT page-table walks, patching required
guest-physical writes that bypass `CR0.WP`, and resuming required
`VMRUN`.

Rustux owns its Ring 0. Every one of those steps collapses into an
ordinary kernel mechanism:

| Their mechanism | Rustux equivalent |
|---|---|
| `#VMEXIT` intercept of `#PF`/`#DE`/`#UD` | Our own IDT handlers — the fault arrives in kernel code already |
| Guest page-table walk to find faulting insn | We have the faulting `rip` + `cr2` directly; `translate` resolves it |
| NPT write bypassing `CR0.WP` | Temporarily map the .text page RW (we own the host page tables) |
| `VMRUN` resume | Return through the exception frame — adjust `rip` or `iret` back |
| 24-core SMP inference pool | One cooperative CPU — **no racing CPU can observe a half-written patch** (their hardest problem is free for us) |
| Hypervisor self-protection (E820 + NPT hiding) | The surgeon is ordinary kernel code protected by the same Ring 0 boundary as everything else |

The concept is the same: **catch the fault before the panic path,
decide, patch or recover, continue without a reboot** — so a hosted
Rustux kernel survives the class of kernel faults that today take the
whole VM down. For a hosting kernel that is the pitch: *the kernel
that patches itself.*

## The decision contract (deterministic first)

Every intercepted CPL=0 fault produces exactly one action, mirroring
their 3-action safety model plus a Rustux-native middle option:

- **`SKIP`** — advance `rip` past the faulting instruction (needs a
  clean instruction-length decode; equivalent to their NOP sled but
  costs zero text writes).
- **`PATCH`** — overwrite the faulting instruction bytes with an
  exact-length `0x90` sled, verified byte-count-equal by the decoder
  before any write. Restricted to a whitelist of recoverable
  instruction classes.
- **`KILL_TASK`** — the option Linux itself uses: a fault in syscall
  or process context kills the faulting task and returns to the
  scheduler. **This is the correct default** — most kernel faults
  are task-scoped, and killing the task preserves every invariant a
  NOP can't (dropped locks, half-done state).
- **`HALT_FOR_DUMP`** — freeze and dump over serial/framebuffer.
  Mandatory when: a spinlock-equivalent is held, fault in IRQ
  context, kernel stack looks corrupt, the fault is *inside* the
  surgeon itself, or the instruction doesn't decode.

Refusal rules are the feature, not the AI. Their model's real
achievement is declining dangerous patches (`HALT_FOR_DUMP` on
spinlock-held faults); a deterministic policy table gets us the same
safety floor before any model is involved.

## Architecture sketch

```
IDT #PF/#DE/#UD handler (kernel mode fault)
  └─> surgeon::on_fault(ctx, cr2, err)
        ├─ context capture: rip/cr2/regs/stack, no alloc, IST stack
        ├─ decode faulting insn (kernel/src/x86dec.rs — own
        │   length-decoder, ~the scope of their x86_decode.c)
        ├─ policy: refuse conditions → HALT_FOR_DUMP
        │          task-context fault → KILL_TASK (default)
        │          whitelisted idempotent site → SKIP or PATCH
        ├─ patch writer: pmap the .text page RW, verify patch_len
        │   == insn_len, write, iret into patched rip
        └─ counters: /proc/sys/kernel/surgeon/* + fbcon HUD banner
```

Phase D adds the verdict channel — the part that makes it theirs
conceptually without copying their design:

```
kernel surgeon ── CrashRecord ──> /dev/surgeon (chardev ring)
userspace daemon <── verdict ──── (SKIP | PATCH bytes | KILL | HALT)
```

Decisions in userspace, mechanism in kernel. The daemon can be dumb
(policy file) or smart (a quantized MiniCPM-class model running as an
ordinary Rustux process — inference is just mmap+matmul, exactly the
workload class we already support). For the hosting story the same
protocol can ride **serial or the QMP channel**: kernel freezes on a
fatal fault, emits the crash record, a *host-side* agent replies with
the verdict — remote remediation of a live guest, no embedded model
needed at all.

## Honest caveats (read before building)

- **A NOP'd fault doesn't restore state.** If the faulting insn was
  the middle of a transaction, skipping it leaves corruption — the
  patch path is only ever safe for provably idempotent sites
  (fault-injection tests, probe reads, logging). That's why
  `KILL_TASK` is the default and `PATCH` is whitelist-gated.
- **LLM-written machine code is a loaded footgun.** If a model ever
  feeds `/dev/surgeon`, validation is non-negotiable: patch length ==
  decoded insn length, bytes restricted to a NOP/`xor`-idiom class,
  single contiguous site at the faulting rip only.
- **Single-CPU is our superpower here.** Cooperative scheduling means
  no concurrent thread can run the code being patched — no int3
  dance, no stop_machine, no cross-CPU icache sync worries.
- This does nothing for **data corruption** — a fault already past
  its first bad write is HALT territory, not patch territory.

## Phases

- **A — recovery plumbing:** IDT fault-context capture, policy gate
  (irq/lock/stack checks → HALT), `KILL_TASK` path for
  syscall-context faults, counters + `/proc/sys/kernel/surgeon`.
  Test: `kernel/user/surgeontest.c` + a debug sysctl that injects a
  controlled kernel fault (their `/proc/surgeon_crash` pattern —
  user code can't fault the kernel directly, so we need a test hook).
  Gate: `make run`, a faulted task dies and the suite still prints
  PASS.
  Status: **complete as of run-607** (runs 88–90 built triage/decode/
  KILL_TASK; run-607 closed the last two gaps — full register
  context in CrashRecord v2 + the serial crash log, and the counters
  at `/proc/sys/kernel/surgeon`). Two design-doc items are N/A by
  construction, not missing: the lock-held refuse (the BKL is
  task-scoped and released by the kill teardown, so refusing on it
  would void KILL_TASK for every syscall-context fault) and the
  stack-corrupt refuse (the kill diverges to the scheduler and never
  resumes through the faulting stack). The injection hook is syscall
  400, not a sysctl — same triple-gated (uid0 + double magic) shape.
- **B — true self-surgery:** the x86-64 length decoder + `SKIP`/
  `PATCH` on whitelisted sites; fault-injection suite proves resume
  continuity (uptime and sibling tasks unchanged).
  Status: **complete** (runs 88–90; `klib::x86dec`, whitelist =
  plain non-frame-relative store, General class, no LOCK;
  cross-site fuzz over real `.text` stores after them).
- **C — verdict channel:** `/dev/surgeon` chardev + the CrashRecord
  protocol; dumb policy daemon first.
  Status: **complete** (runs 88–90 channel + byte-exact rules;
  run-647 poll/epoll readiness + KILL deny verdict + `surgeond`).
  The kernel never blocks a faulting task on userspace: first fault
  at a site kills, the daemon installs a rule, the next fault at
  the same site is skipped/patched — or explicitly killed, if the
  daemon's verdict is deny.
- **D — the fun part:** a quantized model or serial host-agent
  daemon answering verdicts — the llm.asm end-state, Rustux-shaped.
  Status: **complete (run-647 deterministic cut + run-655)**.
  Patch-byte validation is implemented and gated: op 7 on
  `/dev/surgeon` carries a proposal (expected insn bytes +
  replacement bytes, strict 64-byte shape); the kernel refuses
  (EINVAL, `patch_rejected` counter) anything that is not a
  single site inside `.text`, a General-class skip-safe store
  decoding exactly with no trailing bytes, and a replacement of
  exactly the decoded length tiling completely with NOP /
  xor-zeroing idioms only (`klib::x86dec::validate_patch_proposal`).
  At fault time the live bytes are re-read and the whole proposal
  re-validated before any write; refusal falls back to
  `KILL_TASK` with `.text` untouched (`patch_external` counts
  applied external patches). `surgeond --action patch-bytes`
  proposes `xor eax,eax` + NOP sled deterministically;
  `surgeond --host /dev/hvc0` (or `--host-fd N`) forwards each
  CrashRecord v2 verbatim to a host agent and reads one verdict
  line (`kill|skip|patch|patch-bytes <hex>`) within
  `--host-timeout-ms` — timeout, EOF, malformed replies, and
  kernel-refused proposals all fall back to the local `--action`
  policy, so host silence or hostility never blocks recovery and
  never widens the action space. The kernel still never blocks a
  faulting task on userspace or the host: first fault kills, the
  verdict installs a rule, the next fault at the site is
  skipped/patched/killed. A model daemon is now just another
  proposer behind this channel.

Each phase is a normal rung: compiled-proof test, `make run` gate,
scoped audit + cve.now sweep (the CVE class here is kernel
fault-path/exception handling — e.g. the CVE-2019-20175 assert family
shows what a guest-triggerable fault path costs when it's sloppy).
