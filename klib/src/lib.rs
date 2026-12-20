//! klib: kernel library — the Rustux counterpart of the C kernel's `lib/`.
//!
//! Every function here was ported from a C unit under `ports/` and proven
//! behavior-identical against the original's recorded cases before adoption
//! (`rust-anything record`/`diff`/`gate`). Comments cite the C source each
//! port was verified against.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod ahci_parse;
pub mod assoc_array;
pub mod bcd;
pub mod bitmap;
pub mod bitmap_str;
pub mod bitops;
pub mod crc;
pub mod dl_math;
pub mod drm_auth;
pub mod drm_gem;
pub mod drm_mode;
pub mod rt_sched;
pub mod fmt;
pub mod font;
pub mod genradix;
pub mod hash;
pub mod idr;
pub mod interval_tree;
pub mod kfifo;
pub mod kstrtox;
pub mod list_sort;
pub mod llist;
pub mod maple_tree;
pub mod math;
pub mod mig;
pub mod percpu_counter;
pub mod pi_chain;
pub mod prb;
pub mod rbtree;
pub mod rcu;
pub mod radix_tree;
pub mod reaper;
pub mod rhashtable;
pub mod seqbuf;
pub mod sha;
pub mod smp_balance;
pub mod snd_pcm;
pub mod sort;
pub mod string;
pub mod string_helpers;
pub mod vsprintf;
pub mod x86dec;
pub mod xarray;
