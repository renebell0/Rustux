//! Ring 0 Surgeon — Phase A: kernel fault capture + kill-task recovery.
//!
//! Concept: `docs/ring0-surgeon.md`. A CPL0 fault while servicing a task
//! is a kernel bug, but on a single-CPU cooperative kernel the honest
//! recovery is the one Linux's oops-in-process-context makes: kill the
//! task whose syscall hit the bug, keep the kernel alive for everyone
//! else. Faults in IRQ context, in boot/idle context, inside the surgeon
//! itself, or against an already-dying task cannot be survived — those
//! halt for a dump exactly like before.
//!
//! The faulting instruction is decoded with klib::x86dec purely for
//! diagnostics in Phase A: the report names the class/length/bytes so a
//! crash log carries what the surgeon would have had to work with.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Per-cpu IRQ nesting depth (index = smp::current_cpu(), clamped):
/// nonzero means the faulting context ON THIS CPU is an interrupt
/// handler, where killing "the current task" would shoot a bystander —
/// the interrupted task did nothing wrong. Was a single global counter,
/// correct while only the BSP took IRQs; with APs live, a remote cpu's
/// irq window made a LOCAL fault misclassify as in-IRQ and halt an
/// innocent task (gate-caught: UNSURVIVABLE (Irq) during surgeontest).
/// Incremented on every IRQ handler entry, decremented on exit (both
/// the LAPIC-timer scheduler path and the apic device-IRQ path).
static IRQ_DEPTH: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

/// Slot for the running cpu's depth counter. current_cpu() reads
/// TSC_AUX — constant per cpu from ap_entry onward, and any pre-pin
/// firmware residue maps consistently for enter/exit/in_irq alike.
fn depth_slot() -> usize {
    let c = crate::smp::current_cpu() as usize;
    if c < IRQ_DEPTH.len() {
        c
    } else {
        0
    }
}

/// Surgeon recursion guard: nonzero while the surgeon itself is decoding,
/// classifying or logging. A fault inside that window means the crash
/// data itself is hostile or the decoder hit a bug — halt rather than
/// spiral. Cleared immediately before the diverging kill.
static IN_SURGEON: AtomicUsize = AtomicUsize::new(0);

pub fn in_surgeon() -> bool {
    IN_SURGEON.load(Ordering::Relaxed) != 0
}

pub fn irq_enter() {
    IRQ_DEPTH[depth_slot()].fetch_add(1, Ordering::Relaxed);
}

pub fn irq_exit() {
    IRQ_DEPTH[depth_slot()].fetch_sub(1, Ordering::Relaxed);
}

pub fn in_irq() -> bool {
    IRQ_DEPTH[depth_slot()].load(Ordering::Relaxed) != 0
}

/// Fault-context register snapshot, captured in the exception path
/// from the TrapFrame + dispatch-saved regs (cpu.rs report_frame).
/// The interrupted rcx/rbp arrive via the dispatch slots; rsp,
/// rflags, cs, ss come from the hardware frame. This is Phase A's
/// "registro del contexto del fallo": the CrashRecord carries the
/// full context a daemon (or a human reading the serial log) needs
/// to name the faulting site without re-running the fault.
#[derive(Clone, Copy, Debug, Default)]
pub struct FaultRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rflags: u64,
    pub cs: u64,
    pub ss: u64,
}

impl FaultRegs {
    /// The 16 GPRs in record order (rax..r15), for the v2 ring slot.
    pub fn gprs(&self) -> [u64; 16] {
        [
            self.rax, self.rbx, self.rcx, self.rdx, self.rsi, self.rdi, self.rbp, self.rsp,
            self.r8, self.r9, self.r10, self.r11, self.r12, self.r13, self.r14, self.r15,
        ]
    }
}

// ------------------------------------------------------------------
// Phase A counters — the /proc/sys/kernel/surgeon surface.
// Every CPL0 fault that reaches the surgeon is counted once, under
// exactly one outcome bucket (kill/skip/patch/unsurvivable), so
// faults == kills + skips + patches + unsurvivable always holds.
// A PATCH that fails verification falls back to KILL_TASK and is
// counted as a kill, never as a patch: the counters name the action
// actually taken. Counters are plain Relaxed atomics — the fault
// path never blocks on them, and a torn read is a stale read, not
// a wrong decision (the counters never gate an action).
// ------------------------------------------------------------------

static FAULTS: AtomicU64 = AtomicU64::new(0);
static KILLS: AtomicU64 = AtomicU64::new(0);
static SKIPS: AtomicU64 = AtomicU64::new(0);
static PATCHES: AtomicU64 = AtomicU64::new(0);
static UNSURVIVABLE: AtomicU64 = AtomicU64::new(0);
/// run-655: externally proposed patch bytes refused by validation
/// (install-time or fault-time re-validation). Not a fault outcome:
/// a refused proposal installs nothing / falls back to KILL_TASK.
static PATCH_REJECTED: AtomicU64 = AtomicU64::new(0);
/// run-655: externally proposed patches actually written to .text
/// after passing validation twice (install + apply). Subset of
/// PATCHES, which counts every patch actually taken.
static PATCH_EXTERNAL: AtomicU64 = AtomicU64::new(0);

pub fn note_fault() {
    FAULTS.fetch_add(1, Ordering::Relaxed);
}

pub fn note_kill() {
    KILLS.fetch_add(1, Ordering::Relaxed);
}

pub fn note_skip() {
    SKIPS.fetch_add(1, Ordering::Relaxed);
}

pub fn note_patch() {
    PATCHES.fetch_add(1, Ordering::Relaxed);
}

pub fn note_unsurvivable() {
    UNSURVIVABLE.fetch_add(1, Ordering::Relaxed);
}

/// (faults, kills, skips, patches, unsurvivable, dropped,
/// patch_rejected, patch_external) — the /proc/sys/kernel/surgeon
/// snapshot. `dropped` is the ring's overwrite count (REC_DROPPED),
/// not a fault outcome; the patch_* pair (run-655) counts external
/// patch-byte proposals refused / applied, also not fault outcomes.
pub fn counters() -> (u64, u64, u64, u64, u64, u64, u64, u64) {
    (
        FAULTS.load(Ordering::Relaxed),
        KILLS.load(Ordering::Relaxed),
        SKIPS.load(Ordering::Relaxed),
        PATCHES.load(Ordering::Relaxed),
        UNSURVIVABLE.load(Ordering::Relaxed),
        unsafe { *core::ptr::addr_of!(REC_DROPPED) },
        PATCH_REJECTED.load(Ordering::Relaxed),
        PATCH_EXTERNAL.load(Ordering::Relaxed),
    )
}

/// Recovery action chosen for a survivable CPL0 fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Kill the faulting task (default — preserves every invariant).
    KillTask,
    /// Advance rip past the faulting instruction (zero text writes).
    Skip,
    /// Overwrite the faulting instruction with an exact-length NOP
    /// sled and resume into it — permanent, self-healing.
    Patch,
    /// Overwrite with externally proposed bytes (run-655) that
    /// passed validation at install time and are re-validated
    /// against the live bytes at apply time — NOP/xor-idiom only,
    /// exact decoded length, single site at the faulting rip.
    PatchBytes,
}

/// Surgeon self-surgery mode: 0 = KILL_TASK only (production default),
/// 1 = SKIP whitelisted stores, 2 = PATCH whitelisted stores.
/// One-shot: consuming the mode for a decision resets it to 0, so a
/// test-armed kernel falls back to safe defaults after one fault.
static MODE: AtomicUsize = AtomicUsize::new(0);

pub fn arm_mode(mode: usize) {
    MODE.store(mode, Ordering::Relaxed);
}

fn take_mode() -> usize {
    MODE.swap(0, Ordering::Relaxed)
}

/// Conservative memory-store detection from the decoded opcode and the
/// instruction bytes. True only for plain stores whose skip drops
/// nothing but the write itself: no register writeback, no flags
/// dependency chain, no rsp involvement (class/LOCK checks happen
/// before this is consulted).
pub fn is_store(bytes: &[u8; 15], len: usize) -> bool {
    // Locate the opcode byte: skip prefixes (legacy + REX).
    let mut i = 0usize;
    while i < len.min(15) {
        match bytes[i] {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
            | 0x40..=0x4F => i += 1,
            _ => break,
        }
    }
    let Some(&op) = bytes.get(i) else { return false };
    let modrm = bytes.get(i + 1).copied().unwrap_or(0xC0);
    let mod_bits = modrm >> 6;
    match op {
        // mov r8/r32/64 -> r/m (mod != 3 means memory destination).
        0x88 | 0x89 => mod_bits != 3,
        // mov imm -> r/m (Grp11 /0 only; mod != 3 memory destination).
        0xC6 | 0xC7 => mod_bits != 3 && ((modrm >> 3) & 7) == 0,
        // mov rax/eax -> moffs.
        0xA2 | 0xA3 => true,
        _ => false,
    }
}

/// Skip-safety refinement proven by the run-97 fuzz campaign: a store
/// whose base register is rsp or rbp is frame-local spill/reload
/// traffic. NOP-ing it (or skipping it after a fault) leaves the
/// reload reading garbage that downstream code propagates — as
/// pointers, which is exactly how the campaign's site 106 died
/// (`mov [rsp+0x40], rcx` elided -> reloaded garbage -> non-canonical
/// #GP in interrupt context, UNSURVIVABLE). Frame-relative stores
/// essentially never fault in production anyway (the frame is
/// mapped), so excluding them costs nothing and closes the class.
/// Returns true when the modrm makes the store frame-relative.
fn frame_relative(modrm: u8, bytes: &[u8; 15], modrm_pos: usize) -> bool {
    let mod_bits = modrm >> 6;
    if mod_bits == 3 {
        return false; // register direct — not memory at all
    }
    let rm = modrm & 7;
    if rm == 5 {
        // mod=0 is rip-relative (globals — the production-relevant
        // class, keep); mod!=0 is [rbp+disp] — frame traffic.
        return mod_bits != 0;
    }
    if rm == 4 {
        // SIB: base 4 is rsp (any mod); base 5 with mod=0 is bare
        // disp32 (no frame), with mod!=0 is rbp.
        let sib = bytes.get(modrm_pos + 1).copied().unwrap_or(0);
        let base = sib & 7;
        if base == 4 {
            return true; // rsp-based (incl. r12 via REX.B — rare, conservative)
        }
        if base == 5 {
            return mod_bits != 0; // rbp-based
        }
    }
    false
}

/// Full skip-whitelist predicate: a memory store of an accepted
/// opcode form whose target is not frame-relative.
pub fn is_store_skip_safe(bytes: &[u8; 15], len: usize) -> bool {
    if !is_store(bytes, len) {
        return false;
    }
    // Re-locate the modrm position: skip prefixes the same way.
    let mut i = 0usize;
    while i < len.min(15) {
        match bytes[i] {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
            | 0x40..=0x4F => i += 1,
            _ => break,
        }
    }
    // moffs forms have no modrm — absolute/segment targets, keep.
    match bytes.get(i) {
        Some(0xA2) | Some(0xA3) => return true,
        _ => {}
    }
    let Some(&modrm) = bytes.get(i + 1) else { return false };
    !frame_relative(modrm, bytes, i + 1)
}

/// Decide the recovery action for a triage-passed fault. `rep` is the
/// decode report; the one-shot mode gates self-surgery: without an
/// armed mode every fault is KILL_TASK, the documented safe default.
pub fn decide(rep: Option<&InsnReport>, rip: u64) -> Action {
    let mode = take_mode();
    // Verdict source: an explicit daemon KILL rule is a deny verdict
    // and wins over everything, including an armed one-shot test
    // mode — the daemon's standing decision outranks a test hook
    // (run-647, decision table in ports/surgeon-verdict). Otherwise
    // an armed mode wins over a SKIP/PATCH rule. Either way the
    // whitelist below applies unchanged — a verdict can never unlock
    // an action the instruction class forbids.
    let Some(r) = rep else {
        return Action::KillTask;
    };
    let policy = policy_action(rip, r);
    if policy == Some((0, false)) {
        return Action::KillTask;
    }
    // An armed one-shot mode still wins over a SKIP/PATCH rule
    // (including a patch-bytes rule: the kernel sled is the more
    // conservative patch); patch bytes only ever fire unarmed.
    let verdict = if mode != 0 {
        Some((mode as u8, false))
    } else {
        policy
    };
    let Some(v) = verdict else {
        return Action::KillTask;
    };
    // Whitelist: plain memory stores only, never locked — skipping or
    // nop-ing anything else propagates corruption. Class must be
    // General (no control flow, no stack, no privileged op).
    if r.class != klib::x86dec::InsnClass::General || r.has_lock {
        return Action::KillTask;
    }
    if !is_store_skip_safe(&r.bytes, r.len as usize) {
        return Action::KillTask;
    }
    match v {
        (1, _) => Action::Skip,
        (2, false) => Action::Patch,
        (2, true) => Action::PatchBytes,
        _ => Action::KillTask,
    }
}

/// Intel SDM Vol. 3A 9.1.3 same-core self-modifying-code barrier:
/// `cpuid` serializes the instruction fetch/decode pipeline so an
/// immediately-following kernel path cannot execute stale prefetched
/// bytes before the next `iretq`.
#[inline(always)]
fn serialize_icache() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "push rbx",
            "xor eax, eax",
            "cpuid",
            "pop rbx",
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nomem),
        );
    }
}

/// Write `len` instruction bytes to kernel `.text` at `rip` through the
/// supervisor-only `RW | NX` physmap alias (`mm::pmap`), bypassing the
/// read-only `.text` identity PTE without ever clearing `CR0.WP`.
/// Refuses writes outside `[TEXT_LO, TEXT_HI)` once `enforce_wx` has
/// locked the `.text` bounds.
fn poke_text(rip: u64, src: *const u8, len: usize) -> bool {
    if len == 0 || len > 15 {
        return false;
    }
    let tlo = TEXT_LO.load(Ordering::Acquire);
    let thi = TEXT_HI.load(Ordering::Acquire);
    if tlo != 0 {
        let Some(end) = rip.checked_add(len as u64) else {
            return false;
        };
        if rip < tlo || end > thi {
            return false;
        }
    }
    let dst = crate::mm::pmap(rip) as *mut u8;
    // SAFETY: [rip, rip+len) is verified inside loaded kernel .text;
    // `mm::pmap(rip)` maps the same physical bytes RW|NX in supervisor
    // physmap space. Single-CPU cooperative: no concurrent thread executes
    // mid-instruction during the copy.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
    serialize_icache();
    true
}

/// PATCH: overwrite `len` bytes at `rip` with canonical NOPs after
/// re-verifying the target and replacement sled through
/// `klib::x86dec::verify_patch`. Returns false without writing if
/// verification or `.text` bounds fail — the caller falls back to KILL_TASK.
pub fn patch_nops(rip: u64, len: usize) -> bool {
    if len == 0 || len > 15 {
        return false;
    }
    let tlo = TEXT_LO.load(Ordering::Acquire);
    let thi = TEXT_HI.load(Ordering::Acquire);
    if tlo != 0 {
        let Some(end) = rip.checked_add(len as u64) else {
            return false;
        };
        if rip < tlo || end > thi {
            return false;
        }
    }
    let mut orig_bytes = [0u8; 15];
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, orig_bytes.as_mut_ptr(), len);
    }
    let Ok(orig_dec) = klib::x86dec::decode(&orig_bytes[..len]) else {
        return false;
    };
    let mut sled = [0x90u8; 15];
    klib::x86dec::fill_nops(&mut sled[..len]);
    if klib::x86dec::verify_patch(&orig_dec, &sled[..len]).is_err() {
        return false;
    }
    poke_text(rip, sled.as_ptr(), len)
}

/// Why a kernel fault cannot be survived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deny {
    /// Fault inside the surgeon's own decode/report path.
    Recursion,
    /// Fault inside an interrupt handler.
    Irq,
    /// No live task context (boot, idle, or already-dying task).
    NoTask,
    /// Kernel integrity exception — never survivable regardless of
    /// context: double fault, machine check, control-protection, NMI.
    Integrity,
}

/// Decide whether a CPL0 fault at (`vec`, `err`, `rip`) may kill the
/// current task instead of halting. `Some(deny)` explains the refusal.
pub fn triage(vec: u64, err: u64) -> Result<(), Deny> {
    // #DF(8)/#MC(18)/#CP(21)/NMI(2): machine state is untrustworthy —
    // a task teardown is not a meaningful answer to a double fault.
    if matches!(vec, 2 | 8 | 18 | 21) {
        return Err(Deny::Integrity);
    }
    if in_irq() {
        return Err(Deny::Irq);
    }
    if !crate::user::surgeon_cur_task_alive() {
        return Err(Deny::NoTask);
    }
    let _ = err;
    Ok(())
}

/// Borrowed view of the faulting instruction for logging.
pub struct InsnReport {
    pub len: u8,
    pub class: klib::x86dec::InsnClass,
    pub rip_relative: bool,
    pub has_lock: bool,
    pub bytes: [u8; 15],
}

/// Decode the instruction at `rip` for the crash report. Returns None
/// when decoding is unsafe or impossible: instruction-fetch page faults
/// (#PF err bit 4) mean the rip page itself may not be present, so even
/// reading the bytes could re-fault; truncated/invalid encodings also
/// yield None (the report then carries raw bytes only).
pub fn decode_at(rip: u64, vec: u64, err: u64) -> Option<InsnReport> {
    if vec == 14 && err & 0x10 != 0 {
        return None;
    }
    // Canonicality is load-bearing, not hygiene: a control-flow fault
    // (#GP on a jump/call/ret to a non-canonical target) reports rip =
    // the wild TARGET — bytes the CPU never executed — and probing
    // there re-faults inside the surgeon itself (observed: type-3
    // fuzz test, recursive #GP in decode_at's copy, recursion halt).
    // The full safety argument: any fault whose rip page is absent is
    // either an instruction-fetch #PF (excluded above) or a
    // non-canonical-target #GP (excluded here); everything else means
    // the CPU genuinely executed the instruction at rip, so its page
    // is present by construction.
    if rip != (((rip << 16) as i64) >> 16) as u64 {
        return None;
    }
    if rip < 0x1000 {
        return None;
    }
    let mut bytes = [0u8; 15];
    // Never let the probe cross a page boundary: the instruction itself
    // is present, but the NEXT page may not be, and a probe fault is a
    // recursion halt. Truncated input just yields a shorter decode.
    let to_end = 0x1000 - (rip as usize & 0xfff);
    let probe = to_end.min(15);
    // SAFETY: per the argument above, the CPU has already
    // fetched/decoded these bytes, so the pages up to the end of the
    // instruction are present; the read stays within the page
    // containing rip and cannot fault.
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, bytes.as_mut_ptr(), probe);
    }
    let dec = klib::x86dec::decode(&bytes).ok()?;
    Some(InsnReport {
        len: dec.len,
        class: dec.class,
        rip_relative: dec.rip_relative,
        has_lock: dec.has_lock,
        bytes,
    })
}

/// Hex-dump helper for the report: formats the first `len` bytes.
pub fn fmt_bytes<'a>(buf: &'a mut [u8; 64], bytes: &[u8; 15], len: usize) -> &'a str {
    let mut pos = 0usize;
    for b in bytes.iter().take(len.min(15)) {
        let hi = b >> 4;
        let lo = b & 0xf;
        let h = |n: u8| if n < 10 { b'0' + n } else { b'a' + n - 10 };
        if pos + 3 >= buf.len() {
            break;
        }
        if pos != 0 {
            buf[pos] = b' ';
            pos += 1;
        }
        buf[pos] = h(hi);
        buf[pos + 1] = h(lo);
        pos += 2;
    }
    core::str::from_utf8(&buf[..pos]).unwrap_or("")
}

/// Full register line for the crash log: `rax=0x.. rbx=0x.. ...` for
/// the 16 GPRs plus `rfl/cs/ss`. One line, so the serial crash log
/// carries the same context the v2 CrashRecord publishes to the
/// daemon — the "registro del contexto del fallo" in both surfaces.
/// The line is 432 bytes at fixed width (19 regs); the buffer is
/// 448 so truncation is impossible.
pub fn fmt_regs<'a>(buf: &'a mut [u8; 448], regs: &FaultRegs) -> &'a str {
    let names: [&str; 19] = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rfl", "cs", "ss",
    ];
    let vals: [u64; 19] = [
        regs.rax,
        regs.rbx,
        regs.rcx,
        regs.rdx,
        regs.rsi,
        regs.rdi,
        regs.rbp,
        regs.rsp,
        regs.r8,
        regs.r9,
        regs.r10,
        regs.r11,
        regs.r12,
        regs.r13,
        regs.r14,
        regs.r15,
        regs.rflags,
        regs.cs,
        regs.ss,
    ];
    let mut pos = 0usize;
    for (i, (nm, v)) in names.iter().zip(vals.iter()).enumerate() {
        if i != 0 {
            if pos + 1 >= buf.len() {
                break;
            }
            buf[pos] = b' ';
            pos += 1;
        }
        for &b in nm.as_bytes() {
            if pos + 1 >= buf.len() {
                break;
            }
            buf[pos] = b;
            pos += 1;
        }
        if pos + 2 >= buf.len() {
            break;
        }
        buf[pos] = b'=';
        buf[pos + 1] = b'0';
        buf[pos + 2] = b'x';
        pos += 3;
        // Fixed-width 16 hex digits: every register is comparable
        // at a glance, and the line length is constant.
        let h = |n: u64| -> u8 {
            let n = (n & 0xf) as u8;
            if n < 10 {
                b'0' + n
            } else {
                b'a' + n - 10
            }
        };
        for s in (0..16).rev() {
            if pos + 1 >= buf.len() {
                break;
            }
            buf[pos] = h(v >> (s * 4));
            pos += 1;
        }
    }
    core::str::from_utf8(&buf[..pos]).unwrap_or("")
}

/// Enter the surgeon's critical section (recursion guard).
pub fn enter() {
    IN_SURGEON.fetch_add(1, Ordering::Relaxed);
}

/// Leave the surgeon's critical section — called immediately before the
/// diverging task kill so a subsequent unrelated fault is not mistaken
/// for recursion.
pub fn leave() {
    IN_SURGEON.store(0, Ordering::Relaxed);
}

// ------------------------------------------------------------------
// Phase C — verdict channel (/dev/surgeon)
//
// Architecture: policy-driven, never interactive. A privileged
// userspace daemon reads CrashRecords (every surgeon fault publishes
// one) and writes policy rules (rip -> action); decide() consults the
// policy table synchronously in the fault path. The kernel NEVER
// blocks a faulting task on userspace — the fail-safe default stays
// KILL_TASK and policy can only ever select actions that pass the
// same store/class/LOCK whitelist as the test-armed modes. Reactive
// recovery still works: first fault at a site kills the guilty task,
// the daemon reads the report, installs a rule, and the NEXT fault at
// the same site is skipped or patched — with zero kernel-side
// blocking and zero new failure modes inside the exception path.
// ------------------------------------------------------------------

/// Fixed-size crash record, binary protocol version 2 (256 bytes).
/// Layout (little-endian):
///   0  u32 magic 0x53555247 ("SURG")
///   4  u16 version = 2
///   6  u16 len = 256
///   8  u64 seq
///  16  u64 vec
///  24  u64 err
///  32  u64 rip
///  40  u64 cr2
///  48  u64 pid
///  56  u8  action (0 kill, 1 skip, 2 patch)
///  57  u8  insn_len
///  58  u8  class (x86dec InsnClass as u8)
///  59  u8  flags (bit0 lock, bit1 rip-relative)
///  60  [u8; 15] insn bytes
///  75  [u8; 16] comm (NUL-truncated task name)
///  91  u64 rflags
///  99  u64 cs
/// 107  u64 ss
/// 115..128 reserved zero
/// 128  [u64; 16] GPRs in order rax, rbx, rcx, rdx, rsi, rdi, rbp,
///      rsp, r8, r9, r10, r11, r12, r13, r14, r15
/// Bytes 0..91 are byte-identical to the v1 (128-byte) layout, so a
/// v1 reader parsing only the header still finds every field where
/// it expects it; the version/len fields are the v2 signal.
/// The registers are Phase A's fault-context capture: the daemon
/// reads the faulting site's registers without re-running the fault
/// (e.g. the injection site's `mov [rax],imm` proves rax holds the
/// poison address at fault time).
pub const RECORD_LEN: usize = 256;
pub const RECORD_MAGIC: u32 = 0x5355_5247;
const RING: usize = 8;

static mut RECORDS: [[u8; RECORD_LEN]; RING] = [[0u8; RECORD_LEN]; RING];
static mut REC_HEAD: usize = 0; // next write slot
static mut REC_TAIL: usize = 0; // next read slot
static mut REC_SEQ: u64 = 0;
static mut REC_DROPPED: u64 = 0;

/// Deferred poll/epoll wake for the verdict channel (run-647):
/// publish() runs in the exception path and must not touch the task
/// table, so it only sets this flag; tick_services drains it via
/// take_channel_wake() and wakes pollers — the same deferred shape
/// as user.rs's wakeq for pkt/nl/tun arrivals, and Linux's
/// devkmsg_poll + wake_up(&log_wait) split.
static CHANNEL_WAKE: AtomicUsize = AtomicUsize::new(0);

/// True while the ring holds an unread CrashRecord — the POLLIN
/// condition for /dev/surgeon (devkmsg_poll: EPOLLIN iff a record
/// is unread). Monotonic head/tail, so head != tail is exact even
/// across wraparound.
pub fn channel_pending() -> bool {
    let f = crate::pio::irq_save();
    // SAFETY: irq_save/irq_restore pair around two plain reads of
    // the ring counters; same shape as publish/channel_read.
    unsafe {
        let pending =
            *core::ptr::addr_of!(REC_HEAD) != *core::ptr::addr_of!(REC_TAIL);
        crate::pio::irq_restore(f);
        pending
    }
}

/// Drain the deferred wake flag. True once per publish burst.
pub fn take_channel_wake() -> bool {
    CHANNEL_WAKE.swap(0, Ordering::AcqRel) != 0
}

/// Publish one crash record. Called in the exception path, so this is
/// fixed-size memory movement only — no allocation, no locking, no
/// blocking. Overwrites the oldest record when the ring is full and
/// counts the drop.
#[allow(clippy::too_many_arguments)]
pub fn publish(
    vec: u64,
    err: u64,
    rip: u64,
    cr2: u64,
    pid: u64,
    action: u8,
    rep: Option<&InsnReport>,
    comm: &str,
    regs: &FaultRegs,
) {
    let f = crate::pio::irq_save();
    unsafe {
        let rs = &mut *core::ptr::addr_of_mut!(RECORDS);
        let head = *core::ptr::addr_of!(REC_HEAD);
        let tail = *core::ptr::addr_of!(REC_TAIL);
        // `REC_HEAD` and `REC_TAIL` are monotonic unreduced counters
        // indexed via `% RING` (`CVE-2023-53709` ring tail/head class):
        // reducing the counters themselves `% RING` previously collapsed
        // a full 8-record ring (`head == tail`) to empty (`EAGAIN`) and
        // mis-triggered drops whenever `head < tail` after wrap!
        if head.wrapping_sub(tail) >= RING {
            *core::ptr::addr_of_mut!(REC_TAIL) = tail.wrapping_add(1);
            *core::ptr::addr_of_mut!(REC_DROPPED) += 1;
        }
        let r = &mut rs[head % RING];
        r.fill(0);
        let seq = *core::ptr::addr_of!(REC_SEQ) + 1;
        *core::ptr::addr_of_mut!(REC_SEQ) = seq;
        r[0..4].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[6..8].copy_from_slice(&(RECORD_LEN as u16).to_le_bytes());
        r[8..16].copy_from_slice(&seq.to_le_bytes());
        r[16..24].copy_from_slice(&vec.to_le_bytes());
        r[24..32].copy_from_slice(&err.to_le_bytes());
        r[32..40].copy_from_slice(&rip.to_le_bytes());
        r[40..48].copy_from_slice(&cr2.to_le_bytes());
        r[48..56].copy_from_slice(&pid.to_le_bytes());
        r[56] = action;
        if let Some(rep) = rep {
            r[57] = rep.len;
            r[58] = rep.class as u8;
            r[59] = (rep.has_lock as u8) | ((rep.rip_relative as u8) << 1);
            let n = (rep.len as usize).min(15);
            r[60..60 + n].copy_from_slice(&rep.bytes[..n]);
        }
        let cb = comm.as_bytes();
        let cn = cb.len().min(15);
        r[75..75 + cn].copy_from_slice(&cb[..cn]);
        // v2 fault-context capture: frame regs + GPRs (see the
        // layout doc above). The record was zero-filled first, so
        // the 115..128 reserved bytes stay zero.
        r[91..99].copy_from_slice(&regs.rflags.to_le_bytes());
        r[99..107].copy_from_slice(&regs.cs.to_le_bytes());
        r[107..115].copy_from_slice(&regs.ss.to_le_bytes());
        for (i, g) in regs.gprs().iter().enumerate() {
            r[128 + i * 8..128 + (i + 1) * 8].copy_from_slice(&g.to_le_bytes());
        }
        *core::ptr::addr_of_mut!(REC_HEAD) = head.wrapping_add(1);
        CHANNEL_WAKE.store(1, Ordering::Release);
        crate::pio::irq_restore(f);
    }
}

/// Copy the oldest unread record into `dst` (already-validated user
/// window). Returns the record length, 0 when the ring is empty, or a
/// negated errno-ish small value when dst is too small — the user.rs
/// dispatch arm translates.
pub fn channel_read(dst: *mut u8, len: usize) -> u64 {
    if crate::user::sys_geteuid() != 0 {
        return (-1i64) as u64; // EPERM — root-only across inherited fds
    }
    if len < RECORD_LEN {
        return (-22i64) as u64; // EINVAL — fixed-size protocol
    }
    let mut local = [0u8; RECORD_LEN];
    let f = crate::pio::irq_save();
    unsafe {
        let head = *core::ptr::addr_of!(REC_HEAD);
        let tail = *core::ptr::addr_of!(REC_TAIL);
        if head == tail {
            crate::pio::irq_restore(f);
            return (-11i64) as u64; // EAGAIN — nonblocking empty
        }
        let rs = &*core::ptr::addr_of!(RECORDS);
        local.copy_from_slice(&rs[tail % RING]);
        *core::ptr::addr_of_mut!(REC_TAIL) = tail.wrapping_add(1);
        crate::pio::irq_restore(f);
        // SAFETY: dst validated user-writable by the caller; copy from
        // stack snapshot after releasing irq_save.
        core::ptr::copy_nonoverlapping(local.as_ptr(), dst, RECORD_LEN);
    }
    RECORD_LEN as u64
}

// Policy table: exact-rip rules installed by the daemon. 16 slots —
// small on purpose, the whitelist does the heavy lifting.
const POLICY_SLOTS: usize = 16;

#[derive(Clone, Copy)]
struct Policy {
    rip: u64,
    action: u8, // 0 kill (deny), 1 skip, 2 patch
    hits: u64,
    /// Expected instruction bytes at rip — a rule fires only when the
    /// faulting instruction decodes to exactly these bytes. Without
    /// this, a kernel rebuild shifting .text layout would silently
    /// re-target the rule at whatever instruction now lives at rip.
    insn_len: u8,
    insn: [u8; 15],
    /// run-655: externally proposed replacement bytes, validated at
    /// install time (op 7) and re-validated at apply time.
    /// `patch_len == 0` = legacy rule (kernel-generated NOP sled).
    patch_len: u8,
    patch: [u8; 15],
}

static mut POLICIES: [Option<Policy>; POLICY_SLOTS] = [None; POLICY_SLOTS];

fn policy_lookup(rip: u64) -> Option<&'static mut Policy> {
    unsafe {
        let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
        ps.iter_mut().flatten().find(|p| p.rip == rip)
    }
}

/// True iff [rip, rip+len) lies inside the locked kernel `.text`
/// span. Fail-closed: before `enforce_wx` locks the bounds (tlo == 0)
/// nothing is inside — an external patch proposal is never accepted
/// against an unbounded site.
fn text_contains(rip: u64, len: usize) -> bool {
    let tlo = TEXT_LO.load(Ordering::Acquire);
    let thi = TEXT_HI.load(Ordering::Acquire);
    if tlo == 0 || len == 0 || len > 15 {
        return false;
    }
    match rip.checked_add(len as u64) {
        Some(end) => rip >= tlo && end <= thi,
        None => false,
    }
}

/// run-655 install-time validation of an externally proposed patch:
/// the barrier between untrusted bytes (daemon, host agent, model)
/// and `.text`. All must hold: single site inside `.text`; expected
/// instruction decodes exactly (no trailing bytes), General class,
/// no LOCK; patch length == decoded instruction length, tiling
/// completely with NOP / xor-zeroing idioms only
/// (`klib::x86dec::validate_patch_proposal`); and the target is a
/// skip-safe plain store — the same whitelist every other verdict
/// passes, so a proposal can never widen the surgery action space.
fn validate_patch_rule(rip: u64, insn: &[u8], patch: &[u8]) -> bool {
    if !text_contains(rip, insn.len()) {
        return false;
    }
    if klib::x86dec::validate_patch_proposal(insn, patch).is_err() {
        return false;
    }
    let mut padded = [0u8; 15];
    padded[..insn.len()].copy_from_slice(insn);
    is_store_skip_safe(&padded, insn.len())
}

/// run-655 apply-time re-validation + write, called from the fault
/// path when decide() returned PatchBytes. Install-time validation
/// is not trusted here: the live bytes at rip are re-read and must
/// still equal the rule's expected instruction byte-exactly, the
/// proposal is re-validated end to end, and only then are the
/// external bytes poked through the same RW|NX physmap alias as the
/// kernel sled. Any failure counts patch_rejected and returns
/// false — the caller falls back to KILL_TASK, .text untouched.
pub fn apply_patch_bytes(rip: u64, rep: &InsnReport) -> bool {
    let refuse = || {
        PATCH_REJECTED.fetch_add(1, Ordering::Relaxed);
        false
    };
    let Some(p) = policy_lookup(rip) else {
        return refuse();
    };
    let (action, insn_len, insn, patch_len, patch) =
        (p.action, p.insn_len, p.insn, p.patch_len, p.patch);
    let n = insn_len as usize;
    if action != 2 || patch_len == 0 || patch_len != insn_len || rep.len != insn_len {
        return refuse();
    }
    if insn[..n] != rep.bytes[..n] {
        return refuse();
    }
    if !text_contains(rip, n) {
        return refuse();
    }
    // Live bytes, not the fault report's copy: if .text changed
    // since the rule was installed (another patch, a rebuild), the
    // proposal no longer names this site and must not fire.
    let mut live = [0u8; 15];
    // SAFETY: [rip, rip+n) verified inside loaded kernel .text by
    // text_contains; the faulting instruction executed from there.
    unsafe {
        core::ptr::copy_nonoverlapping(rip as *const u8, live.as_mut_ptr(), n);
    }
    if live[..n] != insn[..n] {
        return refuse();
    }
    if !validate_patch_rule(rip, &live[..n], &patch[..n]) {
        return refuse();
    }
    if !poke_text(rip, patch.as_ptr(), n) {
        return refuse();
    }
    PATCH_EXTERNAL.fetch_add(1, Ordering::Relaxed);
    true
}

/// Verdict-channel write protocol: fixed 32-byte commands (v2), plus
/// the 64-byte op 7 patch-bytes command (run-655, below).
///   [0]  op: 1 = add/replace rule, 2 = clear all, 3 = remove one
///   [1]  action (for add: 0 kill, 1 skip, 2 patch)
///   [2]  insn_len (for add: decoded length of the expected
///        instruction at rip, 1..=15 — the rule fires only when the
///        faulting instruction decodes to exactly these bytes)
///   [8..16]  rip u64 LE
///   [16..31] expected insn bytes
/// Op 7 (run-655, 64 bytes — two v2 slots): add/replace a
/// patch-bytes rule. The proposer (daemon/host/model) supplies the
/// replacement bytes; the kernel validates them before installing
/// anything (validate_patch_rule) and re-validates at apply time.
///   [0]  op = 7
///   [1]  action, must be 2 (patch)
///   [2]  insn_len 1..=15, [3] patch_len, must equal insn_len
///   [4..8] reserved, must be zero
///   [8..16]  rip u64 LE — single site, inside kernel .text
///   [16..31] expected insn bytes (zero past insn_len)
///   [32..47] proposed patch bytes (zero past patch_len)
///   [47..64] reserved, must be zero
/// A refused proposal returns EINVAL and counts patch_rejected;
/// nothing is installed. Returns bytes consumed or a negated errno.
pub fn channel_write(src: *const u8, len: usize) -> u64 {
    if crate::user::sys_geteuid() != 0 {
        return (-1i64) as u64; // EPERM — root-only across inherited fds
    }
    if len == 0 || !len.is_multiple_of(32) || len > 32 * 64 {
        return (-22i64) as u64; // EINVAL — whole commands only
    }
    let mut off = 0usize;
    while off < len {
        // Op 7 is the one 64-byte command; peek its op byte first so
        // a truncated proposal is EINVAL, never a half-read rule.
        // SAFETY: src validated user-readable by the caller, and
        // off < len with len a multiple of 32, so 32 bytes remain.
        let peek = unsafe { *src.add(off) };
        let cmd_len = if peek == 7 { 64 } else { 32 };
        if off + cmd_len > len {
            PATCH_REJECTED.fetch_add(1, Ordering::Relaxed);
            return (-22i64) as u64; // EINVAL — truncated proposal
        }
        let mut cmd = [0u8; 64];
        // SAFETY: src validated user-readable by the caller.
        unsafe {
            core::ptr::copy_nonoverlapping(src.add(off), cmd.as_mut_ptr(), cmd_len);
        }
        let op = cmd[0];
        let action = cmd[1];
        let insn_len = cmd[2];
        let rip = u64::from_le_bytes(cmd[8..16].try_into().unwrap());
        match op {
            1 => {
                if action > 2 {
                    return (-22i64) as u64;
                }
                if insn_len == 0 || insn_len > 15 {
                    return (-22i64) as u64; // exact bytes are mandatory
                }
                let mut insn = [0u8; 15];
                insn[..insn_len as usize].copy_from_slice(&cmd[16..16 + insn_len as usize]);
                unsafe {
                    let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                    if let Some(p) = ps.iter_mut().flatten().find(|p| p.rip == rip) {
                        p.action = action;
                        p.insn_len = insn_len;
                        p.insn = insn;
                        p.patch_len = 0;
                        p.patch = [0u8; 15];
                    } else if let Some(slot) = ps.iter_mut().find(|s| s.is_none()) {
                        *slot = Some(Policy {
                            rip,
                            action,
                            hits: 0,
                            insn_len,
                            insn,
                            patch_len: 0,
                            patch: [0u8; 15],
                        });
                    } else {
                        return (-28i64) as u64; // ENOSPC — table full
                    }
                }
            }
            2 => unsafe {
                let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                for s in ps.iter_mut() {
                    *s = None;
                }
            },
            3 => unsafe {
                let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                for s in ps.iter_mut() {
                    if s.is_some_and(|p| p.rip == rip) {
                        *s = None;
                    }
                }
            },
            // Fuzz harness: op 4 scan .text, op 5 patch site, op 6
            // restore site. The site index rides the rip field.
            4 => {
                let r = fuzz_scan();
                if (r as i64) < 0 {
                    return r;
                }
            }
            5 => {
                let r = fuzz_patch(rip as usize);
                if r != 0 {
                    return r as u64;
                }
            }
            6 => {
                let r = fuzz_restore(rip as usize);
                if r != 0 {
                    return r as u64;
                }
            }
            7 => {
                // Patch-bytes proposal: strict shape first (every
                // reserved/padding byte zero, so no field can be
                // smuggled past the validator), then the semantic
                // gate. Any refusal: EINVAL + patch_rejected, and
                // the existing rule at rip (if any) is untouched.
                let patch_len = cmd[3];
                let shape_ok = action == 2
                    && (1..=15).contains(&insn_len)
                    && patch_len == insn_len
                    && cmd[4..8].iter().all(|&b| b == 0)
                    && cmd[16 + insn_len as usize..32].iter().all(|&b| b == 0)
                    && cmd[32 + patch_len as usize..64].iter().all(|&b| b == 0);
                let mut insn = [0u8; 15];
                let mut patch = [0u8; 15];
                if shape_ok {
                    insn[..insn_len as usize].copy_from_slice(&cmd[16..16 + insn_len as usize]);
                    patch[..patch_len as usize].copy_from_slice(&cmd[32..32 + patch_len as usize]);
                }
                if !shape_ok
                    || !validate_patch_rule(
                        rip,
                        &insn[..insn_len as usize],
                        &patch[..patch_len as usize],
                    )
                {
                    PATCH_REJECTED.fetch_add(1, Ordering::Relaxed);
                    return (-22i64) as u64; // EINVAL — proposal refused
                }
                unsafe {
                    let ps = &mut *core::ptr::addr_of_mut!(POLICIES);
                    if let Some(p) = ps.iter_mut().flatten().find(|p| p.rip == rip) {
                        p.action = 2;
                        p.insn_len = insn_len;
                        p.insn = insn;
                        p.patch_len = patch_len;
                        p.patch = patch;
                    } else if let Some(slot) = ps.iter_mut().find(|s| s.is_none()) {
                        *slot = Some(Policy {
                            rip,
                            action: 2,
                            hits: 0,
                            insn_len,
                            insn,
                            patch_len,
                            patch,
                        });
                    } else {
                        return (-28i64) as u64; // ENOSPC — table full
                    }
                }
            }
            _ => return (-22i64) as u64,
        }
        off += cmd_len;
    }
    len as u64
}

/// Policy-driven verdict: consulted by decide() when no one-shot test
/// mode is armed. Returns the rule's action only when the faulting
/// instruction decodes to EXACTLY the bytes the rule names — a rule
/// installed against a different kernel build (shifted .text layout)
/// silently fails to fire, which is the fail-safe direction. Every
/// other gate (whitelist, class, LOCK) applies exactly as for
/// test-armed modes.
pub fn policy_action(rip: u64, rep: &InsnReport) -> Option<(u8, bool)> {
    let p = policy_lookup(rip)?;
    if p.insn_len != rep.len {
        return None;
    }
    let n = (rep.len as usize).min(15);
    if p.insn[..n] != rep.bytes[..n] {
        return None;
    }
    p.hits += 1;
    Some((p.action, p.patch_len != 0))
}

// ------------------------------------------------------------------
// Cross-site fuzzing harness (test-only, channel-gated)
//
// The production-arming question: does eliding a memory store at a
// REAL syscall site leave the kernel coherent? Fault injection is
// unnecessary for the answer — PATCH already replaces stores with
// exact-length NOP sleds, so the harness NOPs real .text stores,
// exercises syscalls, and restores them. Survival evidence plus the
// final frame-accounting equality is the coherence measurement.
//
// Sites are kernel-discovered, never user-supplied: the scan parses
// the loaded PE image's own section table, walks only the .text
// section with x86dec, and collects instructions passing the same
// store/class/LOCK whitelist as surgery verdicts. Userspace refers
// to sites by index — no arbitrary kernel-write primitive exists.
// ------------------------------------------------------------------

/// Runtime span of the loaded kernel image, captured at boot from the
/// UEFI LoadedImage protocol (same source as reserve_kernel_span).
static mut IMAGE_BASE: u64 = 0;
static mut IMAGE_SIZE: u64 = 0;
static TEXT_LO: AtomicU64 = AtomicU64::new(0);
static TEXT_HI: AtomicU64 = AtomicU64::new(0);

pub fn set_image_span(base: u64, size: u64) {
    unsafe {
        *core::ptr::addr_of_mut!(IMAGE_BASE) = base;
        *core::ptr::addr_of_mut!(IMAGE_SIZE) = size;
    }
}

/// Enforce strict W^X across the loaded UEFI kernel PE image:
/// - PE headers + read-only sections (`.rdata`, `.eh_fram`, `.reloc`): `R--` (`NX`)
/// - Code sections (`IMAGE_SCN_MEM_EXECUTE`): `R-X` (read-only, executable)
/// - Writable data sections (`IMAGE_SCN_MEM_WRITE` without execute): `RW-` (`NX`)
///
/// Writable sections are applied last so any shared boundary page stays
/// writable while strictly non-executable (`!(W && X)`). Returns
/// `(rx_pages, ro_pages, rw_nx_pages)`.
pub fn enforce_wx(pml4: u64) -> (usize, usize, usize) {
    unsafe {
        let base = *core::ptr::addr_of!(IMAGE_BASE);
        let size = *core::ptr::addr_of!(IMAGE_SIZE);
        if base == 0 || !(4096..=(64 << 20)).contains(&size) || base & 0xfff != 0 {
            return (0, 0, 0);
        }
        let img_end = (base + size + 0xfff) & !0xfff;
        let hdr = core::slice::from_raw_parts(base as *const u8, 4096);
        let rd16 = |off: usize| -> u64 {
            u16::from_le_bytes([hdr[off], hdr[off + 1]]) as u64
        };
        let rd32 = |off: usize| -> u64 {
            u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]) as u64
        };
        if rd16(0) != 0x5a4d {
            return (0, 0, 0);
        }
        let peoff = rd32(0x3c) as usize;
        let Some(coff) = peoff.checked_add(4) else {
            return (0, 0, 0);
        };
        if coff + 20 > 4096 {
            return (0, 0, 0);
        }
        let nsec = rd16(coff + 2) as usize;
        let opt_size = rd16(coff + 16) as usize;
        let Some(stab) = coff.checked_add(20).and_then(|x| x.checked_add(opt_size)) else {
            return (0, 0, 0);
        };
        let Some(stab_end) = nsec.checked_mul(40).and_then(|n| stab.checked_add(n)) else {
            return (0, 0, 0);
        };
        if nsec == 0 || stab_end > 4096 {
            return (0, 0, 0);
        }

        let mut first_va = size;
        let mut rx_pages = 0usize;
        let mut ro_pages = 0usize;
        let mut rw_pages = 0usize;

        // Pass 1: R-X (.text) and R-- (.rdata/.eh_fram/.reloc).
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            if va < first_va {
                first_va = va;
            }
            let span = raw_len.max(vsize);
            if span == 0 {
                continue;
            }
            let lo = (base.saturating_add(va)) & !0xfff;
            let hi = (base.saturating_add(va).saturating_add(span).saturating_add(0xfff) & !0xfff)
                .min(img_end);
            if lo >= hi {
                continue;
            }
            let exec = chars & 0x2000_0000 != 0;
            let writ = chars & 0x8000_0000 != 0;
            if exec {
                let _ = TEXT_LO.swap(base + va, Ordering::SeqCst);
                let _ = TEXT_HI.swap((base + va + span).min(img_end), Ordering::SeqCst);
                rx_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, false, true);
            } else if !writ {
                ro_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, false, false);
            }
        }

        // PE headers before the first section: R-- (NX).
        let hdr_hi = (base.saturating_add(first_va) & !0xfff).min(img_end);
        if hdr_hi > base {
            ro_pages += crate::mm::set_kernel_range_prot(pml4, base, hdr_hi, false, false);
        }

        // Pass 2: RW- (.data/.bss) — never executable; wins any shared boundary page.
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            let span = raw_len.max(vsize);
            let exec = chars & 0x2000_0000 != 0;
            let writ = chars & 0x8000_0000 != 0;
            if writ && !exec && span > 0 {
                let lo = (base.saturating_add(va)) & !0xfff;
                let hi =
                    (base.saturating_add(va).saturating_add(span).saturating_add(0xfff) & !0xfff)
                        .min(img_end);
                if hi > lo {
                    rw_pages += crate::mm::set_kernel_range_prot(pml4, lo, hi, true, false);
                }
            }
        }

        crate::mm::load_cr3(pml4);
        (rx_pages, ro_pages, rw_pages)
    }
}

const FUZZ_SITES: usize = 256;

#[derive(Clone, Copy)]
struct FuzzSite {
    rip: u64,
    len: u8,
    orig: [u8; 15],
}

static mut SITES: [Option<FuzzSite>; FUZZ_SITES] = [None; FUZZ_SITES];
static mut SITE_COUNT: usize = 0;
/// Active patched site index (`usize::MAX` = none) and owning thread-group
/// id (`0` = none). Mutated via `.swap(..., SeqCst)` (`xchg` opcode 0x87),
/// which `is_store` excludes — `fuzz_scan` can never select the harness's
/// own state-tracking stores as fuzz targets regardless of `.text` layout.
static FUZZ_PATCHED_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static FUZZ_OWNER_TGID: AtomicU64 = AtomicU64::new(0);

/// Scan kernel .text for whitelisted store instructions. Returns the
/// number of sites discovered. Idempotent: re-scanning rebuilds the
/// table (and refuses while any site is still patched — restore
/// first, or the original bytes would be lost).
pub fn fuzz_scan() -> u64 {
    unsafe {
        if FUZZ_PATCHED_IDX.load(Ordering::Acquire) != usize::MAX {
            return (-16i64) as u64; // EBUSY — restore first
        }
        if !crate::user::surgeon_sole_tenant() {
            return (-11i64) as u64; // EAGAIN — concurrent tasks still active
        }
        let base = *core::ptr::addr_of!(IMAGE_BASE);
        let size = *core::ptr::addr_of!(IMAGE_SIZE);
        *core::ptr::addr_of_mut!(SITE_COUNT) = 0;
        let ss = &mut *core::ptr::addr_of_mut!(SITES);
        for s in ss.iter_mut() {
            *s = None;
        }
        if base == 0 || size == 0 || size > (64 << 20) {
            return (-22i64) as u64;
        }
        // Locate .text in our own loaded image. pe::parse is for
        // UNTRUSTED userspace binaries and rejects the kernel image
        // on a userspace-centric size cap — so this is a minimal
        // trusted walk of the section table instead. The headers are
        // part of the loaded image (boot map present).
        let hdr = core::slice::from_raw_parts(base as *const u8, 4096);
        let rd16 = |off: usize| -> u64 {
            u16::from_le_bytes([hdr[off], hdr[off + 1]]) as u64
        };
        let rd32 = |off: usize| -> u64 {
            u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]) as u64
        };
        if rd16(0) != 0x5a4d {
            return (-5i64) as u64; // not our image
        }
        let peoff = rd32(0x3c) as usize;
        let coff = peoff + 4;
        let nsec = rd16(coff + 2) as usize;
        let opt_size = rd16(coff + 16) as usize;
        let stab = coff + 20 + opt_size;
        if stab + nsec * 40 > 4096 {
            return (-5i64) as u64; // section table past the window
        }
        let mut text_lo = 0u64;
        let mut text_hi = 0u64;
        for i in 0..nsec {
            let o = stab + i * 40;
            let vsize = rd32(o + 8);
            let va = rd32(o + 12);
            let raw_len = rd32(o + 16);
            let chars = rd32(o + 36);
            // IMAGE_SCN_MEM_EXECUTE — the code section.
            if chars & 0x2000_0000 != 0 {
                text_lo = base + va;
                text_hi = text_lo + raw_len.max(vsize);
                break;
            }
        }
        if text_lo == 0 {
            return (-6i64) as u64;
        }
        let mut count = 0usize;
        let mut rip = text_lo;
        while rip < text_hi && count < FUZZ_SITES {
            let mut bytes = [0u8; 15];
            let page_left = 0x1000 - (rip as usize & 0xfff);
            let probe = page_left.min(15).min((text_hi - rip) as usize);
            if probe == 0 {
                break;
            }
            // SAFETY: rip inside the loaded image's .text — present.
            core::ptr::copy_nonoverlapping(rip as *const u8, bytes.as_mut_ptr(), probe);
            match klib::x86dec::decode(&bytes) {
                Ok(dec) => {
                    if dec.class == klib::x86dec::InsnClass::General
                        && !dec.has_lock
                        && is_store_skip_safe(&bytes, dec.len as usize)
                    {
                        ss[count] = Some(FuzzSite {
                            rip,
                            len: dec.len,
                            orig: bytes,
                        });
                        count += 1;
                    }
                    rip += dec.len.max(1) as u64;
                }
                Err(_) => {
                    // Undecodable — alignment padding or data inside
                    // the section; step one byte and resync.
                    rip += 1;
                }
            }
        }
        *core::ptr::addr_of_mut!(SITE_COUNT) = count;
        count as u64
    }
}

/// NOP out site `idx` (exact-length sled, original bytes already
/// saved by the scan). Returns 0 or a negated errno.
pub fn fuzz_patch(idx: usize) -> i64 {
    let caller = crate::user::surgeon_cur_tgid();
    if caller == 0 {
        return -1; // EPERM — require live task context
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        let Some(Some(s)) = ss.get(idx) else {
            return -22; // EINVAL — past the scanned count
        };
        if FUZZ_PATCHED_IDX.load(Ordering::Acquire) != usize::MAX {
            return -16; // EBUSY — at most one site patched at a time
        }
        if !crate::user::surgeon_sole_tenant() {
            return -11; // EAGAIN — concurrent tasks would run elided stores
        }
        if !patch_nops(s.rip, s.len as usize) {
            return -22;
        }
        let _ = FUZZ_OWNER_TGID.swap(caller, Ordering::SeqCst);
        let _ = FUZZ_PATCHED_IDX.swap(idx, Ordering::SeqCst);
        0
    }
}

/// Restore site `idx`'s original bytes. Returns 0 or a negated errno.
pub fn fuzz_restore(idx: usize) -> i64 {
    let caller = crate::user::surgeon_cur_tgid();
    let owner = FUZZ_OWNER_TGID.load(Ordering::Acquire);
    if owner != 0 && owner != caller {
        return -1; // EPERM — only the patching thread group may restore
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        let Some(Some(s)) = ss.get(idx) else {
            return -22;
        };
        let active = FUZZ_PATCHED_IDX.load(Ordering::Acquire);
        if active == usize::MAX {
            return 0; // already clean — idempotent
        }
        if active != idx {
            return -22; // EINVAL — different site currently active
        }
        if !poke_text(s.rip, s.orig.as_ptr(), s.len as usize) {
            return -22;
        }
        let _ = FUZZ_PATCHED_IDX.swap(usize::MAX, Ordering::SeqCst);
        let _ = FUZZ_OWNER_TGID.swap(0, Ordering::SeqCst);
        0
    }
}

/// Automatically restore any live .text NOP sled if the owning thread
/// group exits (crash, SIGKILL, or surgeon KILL_TASK mid-storm).
pub fn fuzz_cleanup_tgid(tgid: u64) {
    if tgid == 0 || FUZZ_OWNER_TGID.load(Ordering::Acquire) != tgid {
        return;
    }
    let active = FUZZ_PATCHED_IDX.swap(usize::MAX, Ordering::SeqCst);
    let _ = FUZZ_OWNER_TGID.swap(0, Ordering::SeqCst);
    if active >= FUZZ_SITES {
        return;
    }
    unsafe {
        let ss = &*core::ptr::addr_of!(SITES);
        if let Some(Some(s)) = ss.get(active) {
            let _ = poke_text(s.rip, s.orig.as_ptr(), s.len as usize);
        }
    }
}
