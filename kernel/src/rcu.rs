//! rcu — kernel wiring of the klib RCU core (`klib::rcu`, run-580).
//!
//! Until this rung `call_rcu` existed only in klib: the kernel had no
//! grace periods at all, and every deferred-free site in the data
//! structure ports (`ma_free_rcu`, `assoc_array_rcu_cleanup`,
//! `radix_tree_node_rcu_free`, the rhashtable table free) freed
//! immediately. This module is the kernel half: a shared
//! `klib::rcu::RcuState` driven by real per-CPU quiescent states,
//! with `call_rcu` / `kfree_rcu` / `synchronize_rcu` / `rcu_barrier`
//! for kernel callers and one real consumer (the VFile buffer grow
//! in `user::vfile_grow`, which now publishes the new buffer and
//! frees the old one through `kfree_rcu` instead of inline).
//!
//! ## Why the grace period is real here, and what a QS is
//!
//! Documentation read before implementing (linux-ref v7.4-rc3):
//! `Documentation/RCU/whatisRCU.rst` (removal vs reclamation split;
//! reclamation waits for pre-existing readers), `checklist.rst`
//! (publish before `call_rcu`; callbacks may run in softirq context
//! and must not block; `synchronize_rcu` may block and self-limits),
//! and `kernel/rcu/tiny.c` (`rcu_qs()` records a quiescent state and
//! advances `gp_seq`; `rcu_sched_clock_irq(user)` reports a QS when
//! the tick interrupts user/idle context).
//!
//! Rustux's concurrency shape decides the QS definition. The BKL
//! (smp.rs, run-556) serializes all ring-0 task code with IF clear
//! for the whole hold, and IRQ handlers never spin on it (trylock
//! or defer). So today there is no concurrent kernel reader of a
//! BKL-protected structure: a reader on another CPU either finished
//! before the updater took the BKL or starts after the removal was
//! published. The contexts that DO run outside the BKL — workqueue
//! items, AP kthreads, IRQ/IPI handlers, user mode — are exactly
//! the ones a future lockless reader would live in, so the grace
//! period waits for every online CPU to pass a quiescent state:
//!
//!   - BKL release to depth 0 (`bkl_unlock` / `bkl_release_all`):
//!     the CPU leaves its kernel epoch; any read section it held
//!     under the BKL has ended.
//!   - The scheduling tick (`user::tick`, the contended-tick defer
//!     path, `ap_timer_tick`): the `rcu_sched_clock_irq` analog.
//!   - `work_drain` entry: the CPU is at its idle/work boundary.
//!
//! On top of the QS round, the klib state machine gates completion
//! on the explicit reader counter: `rcu_read_lock`/`rcu_read_unlock`
//! nest in `RcuState::readers`, and a GP that starts while readers
//! are active completes only when the last pre-GP reader unlocks
//! (the `rcu_report_qs_rdp` analog in the port). A reader that
//! grabbed the old pointer before removal is therefore covered
//! twice: by its read section and by its CPU's QS.
//!
//! ## Callback execution context
//!
//! Callbacks run from `drain_try`, which is called with the BKL
//! held (from `bkl_unlock`/`bkl_release_all` just before the
//! release, and from `synchronize_rcu`/`rcu_barrier` whose callers
//! hold the BKL or run single-CPU at boot). That is deliberate:
//! `kalloc` is only IRQ-safe, not SMP-safe — every `kmalloc`/`kfree`
//! caller today is BKL-serialized, so the deferred `kfree` must be
//! too. Callback contract (checklist.rst rule 5 analog): leaf code,
//! no blocking, no BKL acquisition, no `synchronize_rcu` from
//! inside a callback.
//!
//! ## Bounds, honestly
//!
//! The callback queue is the klib fixed ring (`RCU_MAX_CB` = 32).
//! Upstream grows the list; here a full queue self-limits the
//! updater instead: `call_rcu` waits one grace period
//! (`synchronize_rcu`) and retries, exactly the back-pressure
//! checklist.rst describes for `synchronize_rcu`. Only if that wait
//! times out (a CPU stopped reporting QS — a wedged kernel, not a
//! load condition) does the callback leak, counted in `leaked` and
//! printed, never freed early. `synchronize_rcu`/`rcu_barrier`
//! spin (the caller holds the BKL with IF clear; other CPUs report
//! QS from their ticks and BKL releases, which do not need the
//! BKL), bounded, returning false on timeout instead of hanging
//! the boot. The caller's own CPU is excluded from its QS round:
//! the updater is by contract not inside a read section, the same
//! reason blocking `synchronize_rcu` upstream counts the waiter
//! itself as quiescent.
//!
//! Consumers (run-645 + run-651): `user::vfile_grow` (old buffer),
//! `user::pipe_set_size` (old ring, via `free_frames_rcu` — the
//! ring is buddy frames, not kmalloc) and `user::vfile_free_if_dead`
//! (last-close inode data, unpublished from its slot first — the
//! `destroy_inode`/`dentry_free` `call_rcu` shape in fs/inode.c
//! and fs/dcache.c). Each publishes the removal/replacement before
//! retiring the old allocation (checklist.rst ordering); upstream
//! frees the old pipe ring under `pipe->rd_wait.lock` in
//! `pipe_resize_ring` (fs/pipe.c) because pipe readers there are
//! lock-covered, and the BKL is that lock here today — deferring
//! is what keeps a future lockless reader outside the BKL safe,
//! the same rationale as run-645's first consumer.
//!
//! Follow-ups declared, not done here: routing the klib-internal
//! deferred frees (`ma_free_rcu`, `assoc_array_rcu_cleanup`,
//! `radix_tree_node_rcu_free`, rhashtable) through this shared
//! state. Audited run-651 and deliberately NOT routed: those ports
//! own no real allocation — their nodes live in caller-provided
//! pools / simulated memory (indices into a fixed node array), the
//! kernel instantiates them only in boot selftests over stack
//! pools, and deferring a pool slot's reuse past the pool owner's
//! lifetime would be a use-after-free, not a grace period. They
//! get routed when a kernel subsystem owns a real instance with a
//! lockless reader. Per-object `rcu_assign_pointer`/
//! `rcu_dereference` likewise remains future work (publication is
//! a plain store under the BKL today).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use klib::rcu::{
    rcu_call, rcu_read_lock as klib_read_lock, rcu_read_unlock as klib_read_unlock,
    rcu_synchronize, RcuState, RCU_CB_CALL, RCU_CB_KFREE, RCU_GP_DONE, RCU_MAX_CB,
};

use crate::pio::{irq_restore, irq_save};
use crate::smp::WORK_SLOTS;

/// Generic callback: `f(arg)`, leaf code (see module docs).
pub type RcuCallback = extern "C" fn(u64) -> u64;

#[derive(Clone, Copy)]
struct Slot {
    cb: u64,
    arg: u64,
    kind: u8,
    used: bool,
}

const SLOT_EMPTY: Slot = Slot {
    cb: 0,
    arg: 0,
    kind: 0,
    used: false,
};

struct KernelRcu {
    state: RcuState,
    slots: [Slot; RCU_MAX_CB],
    /// A QS round is collecting per-CPU quiescent states.
    round_active: bool,
    snap: [u64; WORK_SLOTS],
    exclude: usize,
    ncpu: usize,
    rounds_done: u64,
    queued: u64,
    fired: u64,
    leaked: u64,
}

// SAFETY: every access is under RCU_LOCK (irqsave spinlock); the
// only lock-free readers are the PENDING/FIRED mirrors below.
static mut RCU: KernelRcu = KernelRcu {
    state: RcuState {
        gp_seq: 0,
        gp_active: 0,
        gp_blockers: 0,
        readers: 0,
        pub_seq: 0,
        ptr: 0,
        warn: 0,
        cb: [klib::rcu::RcuCb {
            id: 0,
            arg: 0,
            gp: 0,
            kind: 0,
        }; RCU_MAX_CB],
        cb_head: 0,
        cb_tail: 0,
        cb_len: 0,
        fired_id: [0; klib::rcu::RCU_MAX_FIRED],
        fired_arg: [0; klib::rcu::RCU_MAX_FIRED],
        fired_kind: [0; klib::rcu::RCU_MAX_FIRED],
        fired_n: 0,
    },
    slots: [SLOT_EMPTY; RCU_MAX_CB],
    round_active: false,
    snap: [0; WORK_SLOTS],
    exclude: 0,
    ncpu: 1,
    rounds_done: 0,
    queued: 0,
    fired: 0,
    leaked: 0,
};

static RCU_LOCK: AtomicBool = AtomicBool::new(false);
/// Per-CPU quiescent-state counters — the `rcu_qs()` analog.
static QS: [AtomicU64; WORK_SLOTS] = [const { AtomicU64::new(0) }; WORK_SLOTS];
/// Lock-free mirrors so the BKL-release hook is one atomic load
/// when no callback is outstanding (the common case).
static PENDING: AtomicU64 = AtomicU64::new(0);
static FIRED_WAITING: AtomicBool = AtomicBool::new(false);
static DRAINING: AtomicBool = AtomicBool::new(false);
static DRAIN_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

fn lock() -> u64 {
    let f = irq_save();
    while RCU_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    f
}

fn unlock(f: u64) {
    RCU_LOCK.store(false, Ordering::Release);
    // SAFETY: f came from irq_save in lock() on this CPU.
    unsafe { irq_restore(f) };
}

/// Record a quiescent state for the calling CPU. Called from the
/// QS sites listed in the module docs; one atomic increment, safe
/// in IRQ context.
pub fn qs() {
    QS[crate::cpu::cpu_slot()].fetch_add(1, Ordering::Release);
}

/// Enter an RCU read-side critical section (nesting). Readers must
/// not block inside the section (checklist.rst).
pub fn read_lock() {
    let f = lock();
    // SAFETY: under RCU_LOCK.
    klib_read_lock(unsafe { &mut (*core::ptr::addr_of_mut!(RCU)).state });
    unlock(f);
}

/// Leave a read-side critical section. The last pre-GP reader out
/// completes the in-flight GP in the klib state; the fired
/// callbacks are executed by the next `drain_try` (BKL context),
/// not here — the unlocker may not hold the BKL.
pub fn read_unlock() {
    let f = lock();
    // SAFETY: under RCU_LOCK.
    let r = unsafe { &mut *core::ptr::addr_of_mut!(RCU) };
    klib_read_unlock(&mut r.state);
    if r.state.fired_n > 0 {
        FIRED_WAITING.store(true, Ordering::Release);
    }
    PENDING.store(r.state.cb_len as u64, Ordering::Release);
    unlock(f);
}

/// Queue `cb(arg)` to run after a full grace period. The removal
/// must already be published before this call (checklist.rst).
/// Returns false only on the counted-leak timeout path.
pub fn call_rcu(cb: RcuCallback, arg: u64) -> bool {
    enqueue(cb as *const () as usize as u64, arg, RCU_CB_CALL)
}

/// `kfree_rcu`: defer `kfree(p)` past a grace period. NULL is a
/// no-op, like `kfree`. `p` must be a live kmalloc pointer whose
/// removal from every shared structure is already published.
pub fn kfree_rcu(p: *mut u8) -> bool {
    if p.is_null() {
        return true;
    }
    enqueue(0, p as u64, RCU_CB_KFREE)
}

extern "C" fn free_frames_cb(arg: u64) -> u64 {
    // arg packs the page-aligned phys block with the buddy order
    // in the low bits (order < 4096 by the guard in
    // free_frames_rcu; phys is 4096-aligned by alloc_frames).
    let order = (arg & 0xfff) as usize;
    crate::kalloc::free_frames_order(arg & !0xfff, order);
    0
}

/// `free_frames_rcu`: defer `free_frames_order(phys, order)` past
/// a grace period — the buddy-frame analog of `kfree_rcu` for
/// allocations that never went through kmalloc (the pipe ring).
/// `phys` must be a live `alloc_frames(order)` block whose removal
/// from every shared structure is already published. NULL is a
/// no-op, like `free_frames_order`. An out-of-range order is a
/// caller bug: the block leaks counted via the queue-full path's
/// honesty rule rather than freeing the wrong span — here it is
/// refused outright and printed, never freed early or wrongly.
pub fn free_frames_rcu(phys: u64, order: usize) -> bool {
    if phys == 0 {
        return true;
    }
    if phys & 0xfff != 0 || order >= 4096 {
        crate::log::printk(format_args!(
            "rustux: rcu: free_frames_rcu refused phys={phys:#x} order={order}"
        ));
        return false;
    }
    call_rcu(free_frames_cb, phys | order as u64)
}

fn enqueue(cb: u64, arg: u64, kind: u8) -> bool {
    loop {
        let f = lock();
        // SAFETY: under RCU_LOCK.
        let r = unsafe { &mut *core::ptr::addr_of_mut!(RCU) };
        if let Some(i) = r.slots.iter().position(|s| !s.used) {
            if rcu_call(&mut r.state, i as u32, arg, kind) == 0 {
                r.slots[i] = Slot {
                    cb,
                    arg,
                    kind,
                    used: true,
                };
                r.queued += 1;
                PENDING.store(r.state.cb_len as u64, Ordering::Release);
                unlock(f);
                return true;
            }
        }
        unlock(f);
        // Queue full (32): self-limit — wait one GP and retry.
        // From a callback or IRQ context that wait is illegal
        // (checklist.rst rules 5/6 analog); leak counted instead
        // of freeing early or spinning in IRQ.
        crate::log::printk(format_args!(
            "rustux: rcu: callback queue full, self-limiting updater"
        ));
        let in_cb = DRAINING.load(Ordering::Acquire)
            && DRAIN_CPU.load(Ordering::Acquire) == crate::cpu::cpu_slot();
        if in_cb || crate::surgeon::in_irq() || !synchronize_rcu() {
            let f = lock();
            // SAFETY: under RCU_LOCK.
            let r = unsafe { &mut *core::ptr::addr_of_mut!(RCU) };
            r.leaked += 1;
            let leaked = r.leaked;
            unlock(f);
            crate::log::printk(format_args!(
                "rustux: rcu: callback queue full, leaking arg={arg:#x} kind={kind} (leaked={leaked})"
            ));
            return false;
        }
    }
}

/// One non-blocking drain step: execute every callback whose grace
/// period has completed, start/advance the QS round otherwise.
/// Caller must hold the BKL (or be single-CPU boot) — callbacks
/// `kfree`, and `kalloc` is BKL-serialized. Returns true when the
/// queue is empty and nothing fired is waiting.
pub fn drain_try() -> bool {
    if PENDING.load(Ordering::Acquire) == 0 && !FIRED_WAITING.load(Ordering::Acquire) {
        return true;
    }
    if DRAINING.swap(true, Ordering::AcqRel) {
        return false;
    }
    DRAIN_CPU.store(crate::cpu::cpu_slot(), Ordering::Release);
    let mut empty = false;
    for _ in 0..(RCU_MAX_CB * 2 + 4) {
        // Collect fired callbacks under the lock; execute outside
        // it (a callback may call_rcu, which takes the lock).
        let mut batch = [SLOT_EMPTY; RCU_MAX_CB];
        let mut n = 0usize;
        let f = lock();
        // SAFETY: under RCU_LOCK.
        let r = unsafe { &mut *core::ptr::addr_of_mut!(RCU) };
        for i in 0..r.state.fired_n as usize {
            let id = r.state.fired_id[i] as usize;
            if id < RCU_MAX_CB && r.slots[id].used {
                batch[n] = r.slots[id];
                n += 1;
                r.slots[id] = SLOT_EMPTY;
            }
        }
        if n > 0 {
            r.fired += n as u64;
        }
        // The klib fired log is fixed-size and never wraps; we
        // consume it wholesale each drain so it cannot fill.
        r.state.fired_n = 0;
        FIRED_WAITING.store(false, Ordering::Release);
        PENDING.store(r.state.cb_len as u64, Ordering::Release);
        if n > 0 {
            unlock(f);
            for s in &batch[..n] {
                if s.kind == RCU_CB_KFREE {
                    // SAFETY: arg is the kmalloc pointer handed to
                    // kfree_rcu, freed exactly once here, after
                    // the grace period.
                    unsafe { crate::kalloc::kfree(s.arg as *mut u8) };
                } else if s.cb != 0 {
                    // SAFETY: cb was posted by call_rcu from a
                    // kernel fn pointer.
                    let fun: RcuCallback = unsafe { core::mem::transmute(s.cb as usize) };
                    fun(s.arg);
                }
            }
            continue;
        }
        if r.state.cb_len == 0 {
            r.round_active = false;
            unlock(f);
            empty = true;
            break;
        }
        if !r.round_active {
            r.ncpu = (crate::smp::cpu_count() as usize).clamp(1, WORK_SLOTS);
            r.exclude = crate::cpu::cpu_slot();
            for (i, q) in QS.iter().enumerate() {
                r.snap[i] = q.load(Ordering::Acquire);
            }
            r.round_active = true;
            unlock(f);
            continue;
        }
        let qs_done = (0..r.ncpu).all(|i| {
            i == r.exclude || QS[i].load(Ordering::Acquire) != r.snap[i]
        });
        if !qs_done {
            unlock(f);
            break;
        }
        // Every online CPU passed a QS since the round started:
        // drive the klib GP. It completes now if no reader is
        // active, or when the last pre-GP reader unlocks.
        let done = rcu_synchronize(&mut r.state) == RCU_GP_DONE;
        r.round_active = false;
        r.rounds_done += 1;
        if r.state.fired_n > 0 {
            FIRED_WAITING.store(true, Ordering::Release);
        }
        PENDING.store(r.state.cb_len as u64, Ordering::Release);
        unlock(f);
        if !done {
            break;
        }
    }
    DRAIN_CPU.store(usize::MAX, Ordering::Release);
    DRAINING.store(false, Ordering::Release);
    empty
}

/// Time bound for the blocking waits, in TSC cycles. QS reports
/// arrive at tick rate (100 Hz) from every online CPU, so a
/// healthy GP completes in ~10 ms of guest time; this bound
/// (~seconds at any plausible TSC frequency) exists only to turn
/// a wedged CPU into a printed timeout instead of a hung boot.
/// TSC, not an iteration count: a drain attempt is heavy enough
/// that an iteration bound is uncalibrated under TCG.
const WAIT_TSC: u64 = 12_000_000_000;

fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: rdtsc is unprivileged and always available on the
    // x86-64 parts QEMU exposes.
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | lo as u64
}

/// `synchronize_rcu`: wait for a grace period that starts now —
/// every CPU quiescent, every pre-existing reader out. Implemented
/// as a dummy callback plus barrier, which is exactly "a GP that
/// began at or after this call has completed". Caller holds the
/// BKL (or boot); returns false on the wedged-CPU timeout.
pub fn synchronize_rcu() -> bool {
    extern "C" fn noop(_arg: u64) -> u64 {
        0
    }
    // Enqueue directly: call_rcu would recurse into synchronize
    // on a full queue; barrier first in that case.
    loop {
        let f = lock();
        // SAFETY: under RCU_LOCK.
        let r = unsafe { &mut *core::ptr::addr_of_mut!(RCU) };
        if let Some(i) = r.slots.iter().position(|s| !s.used) {
            if rcu_call(&mut r.state, i as u32, 0, RCU_CB_CALL) == 0 {
                r.slots[i] = Slot {
                    cb: noop as *const () as usize as u64,
                    arg: 0,
                    kind: RCU_CB_CALL,
                    used: true,
                };
                r.queued += 1;
                PENDING.store(r.state.cb_len as u64, Ordering::Release);
                unlock(f);
                return barrier();
            }
        }
        unlock(f);
        if !barrier() {
            return false;
        }
    }
}

/// `rcu_barrier`: wait until every callback queued before this
/// call has fired. Same context/timeout contract as
/// `synchronize_rcu`.
pub fn barrier() -> bool {
    let start = rdtsc();
    loop {
        if drain_try() {
            return true;
        }
        if rdtsc().wrapping_sub(start) > WAIT_TSC {
            break;
        }
        // Pace drain attempts: QS only advances at tick rate, and
        // hammering RCU_LOCK from the waiter starves the CPUs
        // whose QS the waiter needs.
        for _ in 0..10_000 {
            core::hint::spin_loop();
        }
    }
    crate::log::printk(format_args!(
        "rustux: rcu: barrier timeout, pending={}",
        PENDING.load(Ordering::Acquire)
    ));
    false
}

/// (queued, fired, leaked, pending, gp_rounds_done) for the boot
/// proof and the end-of-run summary.
pub fn stats() -> (u64, u64, u64, u64, u64) {
    let f = lock();
    // SAFETY: under RCU_LOCK.
    let r = unsafe { &*core::ptr::addr_of!(RCU) };
    let s = (
        r.queued,
        r.fired,
        r.leaked,
        r.state.cb_len as u64,
        r.rounds_done,
    );
    unlock(f);
    s
}

static SELFTEST_CB: AtomicU64 = AtomicU64::new(0);

extern "C" fn selftest_cb(arg: u64) -> u64 {
    SELFTEST_CB.store(arg, Ordering::Release);
    0
}

/// Boot proof, run after SMP bring-up (APs online, so the QS round
/// is genuinely cross-CPU) and before the leak-window baseline:
/// a `kfree_rcu` of a direct buddy block must NOT return its
/// frames while a reader is held, and MUST return them after
/// `synchronize_rcu`; a generic `call_rcu` callback likewise fires
/// only after the grace period; and a `free_frames_rcu` buddy
/// block (run-651, the pipe-ring consumer) keeps its frames
/// under a held reader and returns them after. Zero net frames.
pub fn selftest() -> bool {
    let f0 = crate::kalloc::free_frames();
    let p = crate::kalloc::kmalloc(8192);
    if p.is_null() {
        return false;
    }
    // SAFETY: kmalloc returned 8192 writable bytes.
    unsafe { core::ptr::write_bytes(p, 0x5a, 8192) };
    let f1 = crate::kalloc::free_frames();
    if f1 >= f0 {
        // Direct block must have taken frames; bail without leak.
        // SAFETY: p is the live allocation above.
        unsafe { crate::kalloc::kfree(p) };
        return false;
    }
    // run-651 consumer proof: a buddy-frame block retired via
    // free_frames_rcu (the pipe-ring path) likewise keeps its
    // frames while a reader is held.
    let Some(ring) = crate::kalloc::alloc_frames(2) else {
        // SAFETY: p is the live allocation above.
        unsafe { crate::kalloc::kfree(p) };
        return false;
    };
    let f2 = crate::kalloc::free_frames();
    if f2 != f1 - 4 {
        crate::kalloc::free_frames_order(ring, 2);
        // SAFETY: p is the live allocation above.
        unsafe { crate::kalloc::kfree(p) };
        return false;
    }
    SELFTEST_CB.store(0, Ordering::Release);
    read_lock();
    let q1 = kfree_rcu(p);
    let q2 = call_rcu(selftest_cb, 0x1234);
    let q3 = free_frames_rcu(ring, 2);
    // Reader held: no drain may fire any callback, however
    // many QS the APs report meanwhile.
    drain_try();
    let held_ok = crate::kalloc::free_frames() == f2
        && SELFTEST_CB.load(Ordering::Acquire) == 0;
    read_unlock();
    let sync_ok = synchronize_rcu();
    let (queued, fired, leaked, pending, rounds) = stats();
    crate::log::printk(format_args!(
        "rustux: rcu: selftest queued={queued} fired={fired} leaked={leaked} pending={pending} gp_rounds={rounds} cpus={}",
        crate::smp::cpu_count()
    ));
    q1 && q2 && q3
        && held_ok
        && sync_ok
        && crate::kalloc::free_frames() == f0
        && SELFTEST_CB.load(Ordering::Acquire) == 0x1234
        && pending == 0
        && leaked == 0
}
