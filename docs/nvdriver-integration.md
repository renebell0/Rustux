# NVdriver integration path — design document

Status: **design stage, no code vendored yet**. This document lays the path for
integrating [nvdriver](https://github.com/QuixiAI/nvdriver) — the clean-room
`#![no_std]` Rust NVIDIA GPU kernel driver (MIT license) — into rustux.

## What nvdriver is (verified against the repo, commit-scan Dec 2025)

A drop-in replacement for NVIDIA's proprietary `nvidia.ko` on Linux, structured
in four layers:

| Layer | Form | Linux-dependent? |
|---|---|---|
| `nv_rs_abi` | `#![no_std]` Rust, `forbid(unsafe)` | **No** — C/Rust wire structs, ioctl layouts |
| `nv_rs_core` | `#![no_std]` Rust, `forbid(unsafe)` | **No** — ALL driver logic: `gpu/` (9.1M source, the per-arch HALs), `rmapi/` (1.8M), `mmu/` (1.8M), `uvm/` (656K), `fifo/` (408K) |
| `nv_rs_kernel` | Rust staticlib, FFI boundary | Minimal — glue only |
| `kernel-open/nvidia` | **7,487 lines of C adapters** | **Yes — the entire Linux dependency lives here** |

The C shim is organized as ~20 single-facility adapters: `pci_adapter.c`,
`dma_adapter.c`, `irq_adapter.c`, `clock_adapter.c`, `event_work_adapter.c`,
`nano_timer_adapter.c`, `rom_fw_adapter.c` (firmware blob loading),
`registry_adapter.c` (module params), `hwmon_adapter.c`, `rmapi_node.c` /
`uvm_node.c` (the `/dev/nvidia*` ioctl surface). ~645 `nv_rs_*` symbols cross
the FFI boundary. Buffer ownership and user copies stay in C; Rust receives
kernel-copied bytes.

Hardware coverage: pre-GSP families (Maxwell, Pascal, **Volta** — most mature,
verified on 8× physical V100s) run **natively in Rust**; Turing and later go
through GSP-RM firmware transport. MIT-licensed: integration requires only
attribution — license-compatible with rustux without constraint.

## Why the port is architecturally favorable

**rustux is itself a `#![no_std]` Rust kernel.** The C shim exists only because
Linux is a C kernel — for rustux it disappears entirely. `nv_rs_core` can link
directly into the rustux kernel binary as a crate dependency, and the adapter
layer becomes native Rust instead of C-to-Rust FFI. The kernel-service
facilities nvdriver needs are exactly the ones rustux already built for its
existing drivers:

| nvdriver adapter | rustux existing facility | Proven by |
|---|---|---|
| PCI scan / config / BAR mapping | `pci.rs` — enumeration, BAR sizing, MSI-X | nvme, virtio, e1000 |
| DMA-coherent allocation | frame allocator + identity/HHDM mapping | nvme PRPs, virtio rings, e1000 descriptors |
| MSI/MSI-X interrupt registration | `apic.rs` MSI routing | nvme, xhci |
| Kernel timers / work deferral | scheduler + timer wheel | existing subsystems |
| Chardev + ioctl surface | the VFS file-ops/ioctl path | every existing device node |
| Firmware blob loading | initrd/vfile payload machinery | apt/payload delivery |

## What rustux is missing (the gap list)

1. **Memory-type control for GPU BARs** — BAR0/BAR1 are big MMIO + VRAM apertures
   needing write-combining mappings. Rustux's pageattr/PAT machinery covers
   basic UC/WB; WC for large apertures must be verified/extended.
2. **Large contiguous / scatter-gather DMA at GPU scale** — nvdriver allocates
   multi-MB GPU-visible buffers; rustux's allocator is frame-granular, needs a
   scatter-gather or contiguous-range layer for this scale.
3. **The ioctl ABI surface itself** — `/dev/nvidia*` speaks a large RM-API ioctl
   dialect. nvdriver implements it in `nv_rs_core::rmapi` — we inherit the
   implementation, but rustux's ioctl dispatch must route the full command
   space, and user-pointer copying semantics must match (the core expects
   kernel-copied buffers).
4. **GSP firmware blobs** (Turing+) — large binary payloads; initrd machinery
   exists, size budget needs review. Pre-GSP targets (Volta/Pascal) need
   much smaller extracted firmware — the sane first target.
5. **A test-hardware story** — see below. **This is the true gate.**

## The gating constraint: test hardware

QEMU has no NVIDIA GPU emulation. rustux's entire verification pipeline is
qemu-based. Options, in order of practicality:

- **PCI passthrough of a real NVIDIA card into the qemu VM** (VFIO) — works if
  the host has a spare NVIDIA GPU in an isolated IOMMU group. Verification
  stays qemu-native: same `make run`, same harness, the GPU is just passed
  through.
- **Bare-metal rustux on a machine with NVIDIA** — the project's native-boot
  capability exists, but iterating bare-metal is slow and risky.
- **Userspace-first validation** — nvdriver's own oracle/unit tests are
  host-runnable; logic bugs can be caught before any hardware touch.

No kernel work beyond M1 should start until this is answered.

## Milestone ladder

- **M0 — vendoring + build integration** (no hardware needed): vendor
  `nv_rs_core`/`nv_rs_abi` as crates (git submodule or pinned vendored copy
  with upstream tracking), compile into the rustux kernel with aligned flags —
  soft-float/no-SIMD/no-redzone constraints already match rustux's kernel
  build. Proof: kernel links, boots unchanged. License attribution lands here.
- **M1 — PCI probe** (needs any NVIDIA GPU, read-only): enumerate the bus,
  match vendor 0x10de, read `PMC_BOOT` through BAR0, run nvdriver's
  `chip_arch` identification, log the arch family. Proof: boot log line
  correctly identifying the card. Zero writes to hardware.
- **M2 — adapter layer** (needs hardware): native-Rust implementations of the
  facility set — PCI/BAR access, DMA allocation, MSI registration, timers,
  firmware loading. Sized by the C shim's 7.5k lines but much of it is
  MODVERSIONS/ABI-bridge noise irrelevant to us; the real core is smaller.
- **M3 — Volta/Pascal native bring-up** (needs hardware): the pre-GSP native
  Rust HAL path — the most mature part of nvdriver — initialize the GPU,
  prove the engine boots: register reads/writes, clock/telemetry queries.
  Proof: hardware telemetry values in the boot log / a device node.
- **M4 — RM-API ioctl surface** (needs hardware): the `/dev/nvidia*` nodes
  wired through rustux's VFS+ioctl path to `nv_rs_core::rmapi`. First client:
  a minimal rustux userspace ioctl test (open/close/alloc/query), CUDA
  userspace much later.
- **M5 — GSP-RM families** (later): Turing+ support via GSP firmware —
  reuses M2 adapters, adds the GSP transport and blob loading.

Each milestone gates on the standard rung workflow: qemu PASS, zero-leak,
scoped audit, docs. M2+ additionally gate on-hardware.

## Decision points for the user

1. **Hardware**: is there a machine/GPU available for passthrough or bare-metal
   testing? Which GPU generation? (Volta/Pascal = native Rust path, most
   mature; anything Turing+ = GSP-RM.)
2. **Scope ambition**: compute-only (M3/M4 — the CUDA/compute story) vs display
   (modesetting is nvidia-modeset territory, a separate large piece — out of
   initial scope; rustux keeps fbcon for display).
3. **Vendoring mode**: git submodule tracking upstream (nvdriver is young and
   moving fast — 247 commits, active) vs pinned snapshot with manual refresh.
   Recommend submodule-at-pin: track upstream deliberately.

## License note

MIT. Required: preserve the copyright/license notice in vendored copies and
attribution in the README. No copyleft interaction with rustux.
