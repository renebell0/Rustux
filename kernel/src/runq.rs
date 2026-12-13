//! Per-CPU run queues (run-15, rung 15: runqueues por CPU).
//!
//! The global run queue is split into one FIFO ring of task slots
//! per cpu slot (`crate::smp::WORK_SLOTS`). A Runnable task lives on
//! exactly one queue — its home cpu's (`Task::home_cpu`) — or on no
//! queue while it is running (dequeued at pick) or blocked. The
//! scheduler in `user.rs` owns the policy (home pick, reconcile,
//! steal, fallback scan); this module owns only the ring mechanics
//! so the data structure stays host-testable (`rustc --test` on
//! this file — it is `core`-only and takes no `crate::` input).
//!
//! Invariants the policy upholds (see `user.rs`):
//! * `push` is called only for a Runnable task whose `on_runq` is
//!   false; the push sets it true. `pop` / `remove` / `remove_at`
//!   clear it. A slot is therefore on at most one ring.
//! * A stale ring entry — slot reaped and reused, task blocked or
//!   exited, task re-homed or stolen — is dropped lazily at pop
//!   time by the caller's validation, never trusted blindly.
//! * All ring mutation happens under the BKL, the same discipline
//!   as the `TASKS` array: no lock of its own is needed.
//!
//! Capacity is `MAX_TASKS` (224): a queue can never hold more
//! entries than there are task slots, so `push` failing on full
//! only means "reconcile will re-add it later" — never a lost task.

/// One per-cpu FIFO ring of task-slot indices (`u16`: `MAX_TASKS`
/// is 224, far below `u16::MAX`, which doubles as the empty
/// sentinel in the backing array).
pub struct RunQueue<const CAP: usize> {
    ring: [u16; CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const CAP: usize> RunQueue<CAP> {
    /// Empty queue. `const` so the `RUNQ` static can build its
    /// slots with a `const` repeat expression.
    pub const fn new() -> Self {
        Self {
            ring: [u16::MAX; CAP],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Number of entries currently queued.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no entry is queued. Test/debug helper — the
    /// kernel build only uses `len`/`push`/`pop`/`entry`/
    /// `remove(_at)`, so this is `cfg(test)` to keep the build
    /// warning-free.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True when the ring holds `CAP` entries — no slot for another.
    /// Test helper, same reason as `is_empty`.
    #[cfg(test)]
    pub fn is_full(&self) -> bool {
        self.len == CAP
    }

    /// Enqueue `idx` at the tail. False (entry dropped) when full —
    /// the caller falls back to reconcile, which re-adds the task
    /// at the next pick; a task is never lost to a full ring.
    pub fn push(&mut self, idx: u16) -> bool {
        if self.len == CAP {
            return false;
        }
        self.ring[self.tail] = idx;
        self.tail = (self.tail + 1) % CAP;
        self.len += 1;
        true
    }

    /// Dequeue the head entry (oldest Runnable), or `None` when
    /// empty.
    pub fn pop(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        let idx = self.ring[self.head];
        self.ring[self.head] = u16::MAX;
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        Some(idx)
    }

    /// The `pos`-th oldest entry without removing it (`pos` counts
    /// from the head). `None` when `pos >= len`.
    pub fn entry(&self, pos: usize) -> Option<u16> {
        if pos >= self.len {
            return None;
        }
        Some(self.ring[(self.head + pos) % CAP])
    }

    /// True when `idx` is currently queued (linear scan — the ring
    /// holds at most `MAX_TASKS` entries and this is a test helper,
    /// never the pick fast path, so it is `cfg(test)` to keep the
    /// kernel build warning-free).
    #[cfg(test)]
    pub fn contains(&self, idx: u16) -> bool {
        for pos in 0..self.len {
            if self.ring[(self.head + pos) % CAP] == idx {
                return true;
            }
        }
        false
    }

    /// Remove the `pos`-th oldest entry, compacting the ring by
    /// shifting the younger entries one slot toward the head.
    /// `None` when `pos >= len`. Used by the steal path (victim's
    /// ring) and the re-home path.
    pub fn remove_at(&mut self, pos: usize) -> Option<u16> {
        if pos >= self.len {
            return None;
        }
        let idx = self.ring[(self.head + pos) % CAP];
        // Shift entries after pos one step toward the head.
        for p in pos..self.len - 1 {
            let from = (self.head + p + 1) % CAP;
            let to = (self.head + p) % CAP;
            self.ring[to] = self.ring[from];
        }
        let last = (self.head + self.len - 1) % CAP;
        self.ring[last] = u16::MAX;
        self.tail = last;
        self.len -= 1;
        Some(idx)
    }

    /// Remove `idx` wherever it sits in the ring. False when the
    /// entry is not queued (already dequeued, or never enqueued).
    pub fn remove(&mut self, idx: u16) -> bool {
        for pos in 0..self.len {
            if self.ring[(self.head + pos) % CAP] == idx {
                self.remove_at(pos);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::RunQueue;

    #[test]
    fn fifo_order() {
        let mut q: RunQueue<8> = RunQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.len(), 0);
        assert_eq!(q.pop(), None);
        assert!(q.push(3));
        assert!(q.push(1));
        assert!(q.push(4));
        assert_eq!(q.len(), 3);
        assert_eq!(q.entry(0), Some(3));
        assert_eq!(q.entry(1), Some(1));
        assert_eq!(q.entry(2), Some(4));
        assert_eq!(q.entry(3), None);
        assert!(q.contains(1));
        assert!(!q.contains(9));
        assert_eq!(q.pop(), Some(3));
        assert_eq!(q.pop(), Some(1));
        assert_eq!(q.pop(), Some(4));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn wraparound_keeps_order() {
        let mut q: RunQueue<4> = RunQueue::new();
        assert!(q.push(10));
        assert!(q.push(11));
        assert!(q.push(12));
        assert_eq!(q.pop(), Some(10));
        assert_eq!(q.pop(), Some(11));
        // Head has wrapped past the first two slots; the tail
        // wraps next — order must stay FIFO.
        assert!(q.push(13));
        assert!(q.push(14));
        assert!(q.push(15));
        assert!(q.is_full());
        assert!(!q.push(16)); // full: dropped, not overwritten
        assert_eq!(q.pop(), Some(12));
        assert_eq!(q.pop(), Some(13));
        assert_eq!(q.pop(), Some(14));
        assert_eq!(q.pop(), Some(15));
        assert!(q.is_empty());
    }

    #[test]
    fn remove_middle_head_tail() {
        let mut q: RunQueue<8> = RunQueue::new();
        for i in 1..=5u16 {
            assert!(q.push(i));
        }
        assert!(q.remove(3)); // middle
        assert_eq!(q.len(), 4);
        assert_eq!(q.entry(0), Some(1));
        assert_eq!(q.entry(1), Some(2));
        assert_eq!(q.entry(2), Some(4));
        assert_eq!(q.entry(3), Some(5));
        assert!(q.remove(1)); // head
        assert!(q.remove(5)); // tail
        assert_eq!(q.pop(), Some(2));
        assert_eq!(q.pop(), Some(4));
        assert!(q.is_empty());
        assert!(!q.remove(2)); // already gone
        assert_eq!(q.remove_at(0), None);
    }

    #[test]
    fn remove_at_shifts_across_wrap() {
        let mut q: RunQueue<4> = RunQueue::new();
        assert!(q.push(20));
        assert!(q.push(21));
        assert_eq!(q.pop(), Some(20));
        assert!(q.push(22));
        assert!(q.push(23));
        assert!(q.push(24)); // tail wrapped to slot 0
        assert_eq!(q.len(), 4);
        assert_eq!(q.remove_at(1), Some(22));
        assert_eq!(q.len(), 3);
        assert_eq!(q.pop(), Some(21));
        assert_eq!(q.pop(), Some(23));
        assert_eq!(q.pop(), Some(24));
        assert!(q.is_empty());
    }

    #[test]
    fn single_slot_queue() {
        let mut q: RunQueue<1> = RunQueue::new();
        assert!(q.push(7));
        assert!(!q.push(8));
        assert_eq!(q.pop(), Some(7));
        assert_eq!(q.pop(), None);
    }
}
