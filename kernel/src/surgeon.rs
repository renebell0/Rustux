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

use core::sync::atomic::{AtomicUsize, Ordering};

/// IRQ nesting depth: nonzero means the faulting context is an interrupt
/// handler, where killing "the current task" would shoot a bystander —
/// the interrupted task did nothing wrong. Incremented on every IRQ
/// handler entry, decremented on exit (both the LAPIC-timer scheduler
/// path and the apic device-IRQ path).
static IRQ_DEPTH: AtomicUsize = AtomicUsize::new(0);

/// Surgeon recursion guard: nonzero while the surgeon itself is decoding,
/// classifying or logging. A fault inside that window means the crash
/// data itself is hostile or the decoder hit a bug — halt rather than
/// spiral. Cleared immediately before the diverging kill.
static IN_SURGEON: AtomicUsize = AtomicUsize::new(0);

pub fn in_surgeon() -> bool {
    IN_SURGEON.load(Ordering::Relaxed) != 0
}

pub fn irq_enter() {
    IRQ_DEPTH.fetch_add(1, Ordering::Relaxed);
}

pub fn irq_exit() {
    IRQ_DEPTH.fetch_sub(1, Ordering::Relaxed);
}

pub fn in_irq() -> bool {
    IRQ_DEPTH.load(Ordering::Relaxed) != 0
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

/// Decide the recovery action for a triage-passed fault. `rep` is the
/// decode report; the one-shot mode gates self-surgery: without an
/// armed mode every fault is KILL_TASK, the documented safe default.
pub fn decide(rep: Option<&InsnReport>) -> Action {
    let mode = take_mode();
    if mode == 0 {
        return Action::KillTask;
    }
    let Some(r) = rep else {
        return Action::KillTask;
    };
    // Whitelist: plain memory stores only, never locked — skipping or
    // nop-ing anything else propagates corruption. Class must be
    // General (no control flow, no stack, no privileged op).
    if r.class != klib::x86dec::InsnClass::General || r.has_lock {
        return Action::KillTask;
    }
    if !is_store(&r.bytes, r.len as usize) {
        return Action::KillTask;
    }
    match mode {
        1 => Action::Skip,
        2 => Action::Patch,
        _ => Action::KillTask,
    }
}

/// PATCH: overwrite `len` bytes at `rip` with canonical NOPs. Returns
/// false without writing if the length is implausible — the caller
/// falls back to KILL_TASK.
pub fn patch_nops(rip: u64, len: usize) -> bool {
    if len == 0 || len > 15 {
        return false;
    }
    let mut sled = [0x90u8; 15];
    klib::x86dec::fill_nops(&mut sled[..len]);
    // SAFETY: rip is the faulting instruction in kernel .text, which
    // the boot map carries P|RW (no W^X split yet). len == the decoded
    // instruction length verified by x86dec, so the sled covers exactly
    // the faulting instruction and nothing beyond it. Single-CPU
    // cooperative: no concurrent thread can be mid-execution inside
    // these bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(sled.as_ptr(), rip as *mut u8, len);
    }
    true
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
