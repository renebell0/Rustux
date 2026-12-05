# NVdriver integration path — design document

Status: **M0/M1/M2 complete; M3 pre-silicon validation COMPLETE (30 rungs, run-504–run-537n); hardware bring-up is the only remaining work**.
This document lays the path for integrating
[nvdriver](https://github.com/QuixiAI/nvdriver) — the clean-room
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
   needing write-combining mappings. CLOSED (M2): PAT programmed with the Linux
   layout, mm::mark_physmap_uc retypes physmap translations in place,
   qemu-proven.
2. **Large contiguous / scatter-gather DMA at GPU scale** — nvdriver allocates
   multi-MB GPU-visible buffers; rustux's allocator is frame-granular. CLOSED
   (run-525/537n): radix3 NV_MEMORY_NONCONTIGUOUS design consumes scattered
   PageRuns; stage_blob_scattered implements chunked buddy staging.
3. **The ioctl ABI surface itself** — `/dev/nvidia*` speaks a large RM-API ioctl
   dialect. nvdriver implements it in `nv_rs_core::rmapi` — we inherit the
   implementation, but rustux's ioctl dispatch must route the full command
   space, and user-pointer copying semantics must match (the core expects
   kernel-copied buffers).
4. **GSP firmware blobs** (Turing+) — SIZE FACT established: gsp_ga10x.bin
   580.178.04 is **72 MiB** (gsp_tu10x 29 MiB; 570.x 61-64 MiB). Contiguous
   staging is impossible (VFILE_MAX 32 MiB); scattered staging is mandatory
   and implemented (run-537n). TRANSPORT CLOSED (run-538n): cpio::find
   slices the initrd archive directly — the vfile cap never applies to
   archive reads, so a single 72 MiB blob in the initrd needs no new
   machinery. MAX_INITRD raised to 256 MiB (test initrd alone is already
   121 MiB — the blob would not have fit). Proven end-to-end at order-5
   hardware-day geometry.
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

**ANSWERED (Dec 2025)**: the user has two dedicated test machines —
an **RTX 2080 Super** (Turing, TU104) and an **RTX 3090 Ti** (Ampere, GA102).
Both are GSP-RM family — no pre-GSP hardware is available, so the native
pre-GSP HAL path (Volta/Pascal) is OUT of the initial plan and the GSP-RM
transport becomes the mainline target. This is well-supported territory:
nvdriver's Turing+ support is verified upstream on **RTX 3090** (plus
3050 Ti Laptop and 4060), and GA10x has a dedicated split-RM path
(`kernel/ga10x*.rs` + `gpu/gsp_*.rs`). **Primary target: the 3090 Ti**
(same silicon generation as upstream's verified 3090); the 2080 Super is
the secondary/cross-check target (Turing exercises the same GSP transport
with an older firmware interface revision).

Consequences vs the original ladder:
- GSP firmware blobs are REQUIRED from the first hardware rung (~tens of MB
  per generation, extracted from NVIDIA's driver package or shipped in
  nvdriver's install flow) — the initrd/payload machinery must carry them.
- M3 re-scopes from "Volta native bring-up" to "GSP-RM bring-up on GA102":
  load GSP firmware, boot the GSP processor, establish the RPC channel,
  first RM-API control call round-trip.
- Iteration is bare-metal on the test machines (they are separate physical
  boxes) — a slower loop than qemu; mitigate by keeping every qemu-verifiable
  layer (build, PCI-probe logic, ioctl routing) in the standard pipeline and
  batching hardware runs. Boot media: rustux already boots UEFI — USB or
  disk install on the test box.

## Milestone ladder

- **M0 — vendoring + build integration** (no hardware needed): vendor
  `nv_rs_core`/`nv_rs_abi` as crates (git submodule or pinned vendored copy
  with upstream tracking), compile into the rustux kernel with aligned flags —
  soft-float/no-SIMD/no-redzone constraints already match rustux's kernel
  build. Proof: kernel links, boots unchanged. License attribution lands here.
- **M1 — PCI probe** (needs any NVIDIA GPU, read-only): enumerate the bus,
  match vendor 0x10de display-class functions, read `PMC_BOOT` through BAR0,
  run nvdriver's `chip_arch` identification, log the arch family. Implemented:
  the scan records the first NVIDIA display function, rejects I/O and 64-bit
  BAR0 forms, requires memory decode, validates the fixed register span against
  conventional RAM and the physmap bound, and performs only two volatile reads
  (`PMC_BOOT_0` and `PMC_BOOT_42`). Proof remaining: boot log line correctly
  identifying the card on the RTX test machines. Zero writes to hardware;
  because BAR sizing requires config writes, BAR-length/resource validation is
  explicitly deferred to M2 hardware validation.
  UPDATE run-514: host-bridge aperture validation DONE — static _CRS
  extraction (device-frame + scope-reopen correlation) and read-only BAR
  cross-check, qemu-proven viol=0. M2 adapter layer COMPLETE.
- **M2 — adapter layer** (needs hardware): native-Rust implementations of the
  facility set — PCI/BAR access, DMA allocation, MSI registration, timers,
  firmware loading. Sized by the C shim's 7.5k lines but much of it is
  MODVERSIONS/ABI-bridge noise irrelevant to us; the real core is smaller.
  Started qemu-verifiable pieces: authoritative BAR0 sizing/resource
  validation and a coherent DMA64 backend driven through nv_rs_core's
  dma::Manager lifecycle. MSI, timing, firmware loading, host-bridge aperture validation,
  and explicit UC/WC MMIO mappings remain. Bounded RegisterIo/config-window
  access is implemented and qemu-proven against backing memory; real MMIO use
  remains hardware-gated. Host timer/delay services are implemented: a
  calibrated-TSC HostClock (monotonic_ns + round-up delay_us) and a
  GspSequencerIo SequencerHost running nv_rs_core's real RPC sequencer
  decoder/executor in qemu against backing memory — host-side delays only,
  GPU-time (PTIMER) paths stay hardware-gated. Firmware blob loading is
  implemented: canonical-path resolution through the payload store
  (vfiles override initrd, /lib/firmware semantics) plus coherent-DMA
  staging, qemu-proven end-to-end with a generated booter fixture accepted
  by nv_rs_core's real parse_booter. Host-bridge aperture validation is
  in progress as the AML arc: the table layer is done (shared XSDT walk,
  checksum-verified DSDT extraction, fail-closed inventory validation,
  qemu-proven) and so is the structural AML parser (byte-exact validated
  opcode walker, oracle-proven against qemu's real DSDT offline before
  the Rust port). Next: the evaluation engine for the dynamic PCI0 _CRS
  (operation regions, fields, arithmetic) — SUPERSEDED run-514: qemu's PCI0
  _CRS is a static buffer, extraction replaced evaluation; dynamic-template
  hardware falls back to validation-unavailable, fail-closed. Cross-check
  itself. UC memory-type control is complete: PAT programmed with the
  Linux layout, mm::mark_physmap_uc retypes physmap translations in place
  (split-on-demand, no aliasing window), qemu-proven on owned frames;
  probe-time wiring for the real BAR is one line on hardware.
  The timeout::Io service is complete: OS_TIMER/OS_DELAY expiry through the
  vendor Session state machine over the TSC clock, GPU-time services
  fail-closed until the GPU manager exists. The MSI-X decode/validation
  layer is complete: validate_msix_layout bounds table/PBA extents against
  authoritative BAR sizing (no escapes, no overlap, qword alignment) before
  any vector write, qemu-proven against the real NVMe controller's genuine
  capability layout; actual vector registration/handler wiring is host-side
  future work once GSP bring-up defines the interrupt contract.
- **M3 — GSP-RM bring-up on the 3090 Ti** (needs hardware): load the GA102
  GSP firmware blob, boot the GSP, establish the RM-API RPC transport, first
  control call round-trip, clock/telemetry query. Proof: hardware telemetry
  in the boot log / a device node. (Original scope was Volta pre-GSP native —
  re-scoped: no pre-GSP hardware available.)
- **M4 — RM-API ioctl surface** (needs hardware): the `/dev/nvidia*` nodes
  wired through rustux's VFS+ioctl path to `nv_rs_core::rmapi`. First client:
  a minimal rustux userspace ioctl test (open/close/alloc/query), CUDA
  userspace much later.
- **M5 — GSP-RM families** (later): Turing+ support via GSP firmware —
  reuses M2 adapters, adds the GSP transport and blob loading.

Each milestone gates on the standard rung workflow: qemu PASS, zero-leak,
scoped audit, docs. M2+ additionally gate on-hardware.

## Decision points for the user

1. **Hardware**: ANSWERED — RTX 3090 Ti primary (matches upstream-verified
   RTX 3090 silicon), RTX 2080 Super secondary. Both GSP-RM; bare-metal
   iteration on the dedicated boxes.
2. **Scope ambition**: compute-only (M3/M4 — the CUDA/compute story) vs display
   (modesetting is nvidia-modeset territory, a separate large piece — out of
   initial scope; rustux keeps fbcon for display).
3. **Vendoring mode**: git submodule tracking upstream (nvdriver is young and
   moving fast — 247 commits, active) vs pinned snapshot with manual refresh.
   Recommend submodule-at-pin: track upstream deliberately.

## License note

MIT. Required: preserve the copyright/license notice in vendored copies and
attribution in the README. No copyleft interaction with rustux.

## M3 readiness survey (run-514 aftermath, hardware-session bridge)

nv_rs_core ships the full GA10x GSP bring-up arsenal; the hardware session
should consume it in this order, plugging the M2 adapters as noted:

1. **VBIOS/fwsec chain** (`ga10x_gsp::find_fwsec`/`parse_fwsec`/`patch_fwsec_dmem`)
   — needs the PCI expansion ROM read path; run-517 DELIVERED the host
   service: rom_bar probe + structural validation, qemu-proven against a
   deterministic fixture (the "untestable" assumption was wrong — qemu
   exposes the full ROM BAR machinery to romfile content). The parse chain
   itself is now proven (nvdriver-m3-fwsec): synthetic fixture through the
   real find_fwsec/parse_fwsec with exact field decode and seven rejection
   controls. Hardware-side: point it at the real GA102 ROM.
2. **Booter load** (`parse_booter` — already proven against the fixture
   in the M2 firmware rung; run-516 adds the PRODUCTION embedded GA102
   binaries end-to-end: parse + invariants + DMA staging, all green in qemu) — consumes the GSP firmware blob via
   `firmware_load` + `stage_firmware` DMA staging; signatures fuse-checked
   through SEC2 (acr_load::run_hs) — first real hardware interaction.
3. **ACR/SEC2 heavy-load** (`acr_load::init_locked`/`write_region_image`/
   `run_hs`) — Services trait needs: RegisterIo (done), DMA64 (done),
   timeout::Io (done), delay (done) — the M2 adapter set was scoped to
   exactly this consumer.
4. **FB layout + WPR2** (`FbLayout` in ga10x_gsp) — arithmetic validated
   in qemu (nvdriver-m3-fblayout): ordering/alignment/fail-closed invariants
   pinned with RTX 3090 Ti-realistic parameters; vga_workspace bit-3
   semantics documented in HANDOVER. Still hardware-side: host physical
   must be invisible to the CPU after boot — security boundary).
5. **GSP-RM RPC transport** — page-ring + message framing validated in qemu
   (nvdriver-m3-ring): wrap arithmetic, checksum corruption detection,
   queue-full semantics pinned. Radix3 image-table builder validated
   (nvdriver-m3-radix3): sizing/geometry/1 GiB-cap boundary pinned.
   Remaining is hardware-side
   memory, then `initialize_engines` (bringup.rs state machine).
6. **Interrupts** — MSI-X validation layer done; vector registration +
   handler plumbing is kernel-side work, qemu-developable against the
   NVMe controller's real MSI-X table if desired before hardware.

Known hardware-validation gates carried from M2 audits (must be checked
on the GA102 host before trusting any of it): invariant-TSC on that
machine, MMIO memory type on the real BAR0, aperture validation on real
firmware (dynamic _CRS -> unavailable fallback expected on some AMI
boards), DMA coherence/IOMMU state, GPU pre-quiescence before WPR2 setup.


## FINAL PRE-SILICON ADDENDUM (run-515..run-537n) — hardware-day consumption order

Everything driver-side of the GA102 boot is qemu-validated. This section is
the authoritative semantic summary; HANDOVER.md has per-rung forensics.

### Validated surface map

| Boot stage | Proof rungs |
|---|---|
| VBIOS/fwsec chain (find/parse/patch/sigsel) | m3-fwsec, 518, 521 |
| Booter binaries: production GA102 ucodes, parse + DMA staging | 516 |
| SEC2 execution: exact write sequence, secure-bit boundary, bounded timeouts, error distinctness | 529n |
| FB layout/WPR2 arithmetic, fail-closed | m3-fblayout, 528n (readback verification) |
| Radix3: sizing, geometry, scattered multi-run placement, 1 GiB cap | m3-radix3, 525 |
| Ring transport: primitives, fragmentation, production send/recv | m3-ring, 523, 527, 534n |
| Both ABIs: R580 and R620 framing, orchestration end-to-end | 526, 532n, 533n, 535n |
| Full boot composition rehearsal: ELF→parse→payloads→plan→execute | 524, 532n/533n |
| Scattered firmware staging service (72 MiB requirement) | 537n |

### Integration semantics that MUST be respected on hardware day

Each of these was a genuine catch, not documentation filler:

1. **Length-oracle contract** (run-534n): `recv_rpc_reassembled` treats
   `out_payload.len()` as the EXACT expected response length. Oversized
   buffers degrade to timeout (0x65), not error — mis-sized response buffers
   cost debugging time, not crashes.
2. **Padded MCTP sizing** (run-526): in encrypted mode `mctp_payload_size`
   pads to whole pages; the unpack slice must span the padding. Boot uses
   plaintext mode, but any encrypted-session work must pass full ring pages.
3. **Ring-fill rule** (run-534n): never fill the ring to head==tail —
   indistinguishable from empty. Producer must stop at RP−1.
4. **Secure-bit boundary** (run-529n): IMEM chunks below `sec_imem_offset`
   DMA with secure-bit clear; at/above set. Verified exactly at the boundary.
5. **Timeout/error distinctness** (run-529n/532n): ERR_TIMEOUT 0x65 vs
   ERR_GENERIC 0xffff vs propagated rpc_result — never conflate.
6. **Exact happy-path write count** (run-532n): 10 register writes
   (2 resets + 3 bootstrap + 4 head publishes + 1 tail) — deviation means
   the sequence broke; useful as a hardware-day smoke invariant.
7. **Decode-before-tail-advance** (run-527): corrupt frames must freeze
   rx_tail; the production recv does this correctly — if hacking on the
   transport, preserve it.

### ABI decision

The pin targets 580.178.04, but current linux-firmware ships 620.x blobs.
BOTH ABIs are validated end-to-end — boot whichever firmware generation is
found on the hardware host. `GspAbiVersion::R620` path is not second-class.

### Hardware-day consumption order

1. ROM extraction (run-517 service) → find_fwsec on the real GA102 ROM →
   parse/patch chain with production bytes (validated semantics, real input).
2. Obtain the blob via tools/fetch-gsp-fw.py --version (run-539n/540n —
   sha256-pinned, structurally pre-validated, version-exact) into
   kernel/user/gspfw/ at the canonical path (run-541n mirrors it into the
   initrd automatically). TARGET RECOMMENDATION: prefer R620/620.73.04 —
   fwimage is only 18.2 MB vs 580's 71.5 MB, radix3 total 18.3 MB, 9 order-9
   run descriptors, both blobs equally production-validated; use 580.178.04
   only if R580-specific behavior is wanted. Canonical paths: R580 ->
   nvidia/580.178.04/gsp_ga10x.bin, R620 -> nvidia/620.70.06/gsp_ga10x.bin
   (yes, 620.70.06 even for the 620.73.04 blob — firmware_filename_for_abi
   keys on the preferred release). Firmware loads once at boot when
   contiguous memory is plentiful — order-9 chunks are the right geometry;
   the order-5 guidance applies to running-system allocation, not boot.
3. stage_blob_scattered the fwimage; write_boot_payloads into radix3 runs.
4. execute_sec2_booter_load with real register behavior — watch the exact
   write sequence against the validated choreography.
5. verify_frts_wpr2 — the acceptance gate comparisons are proven exact.
6. execute_gsp_boot_with_abi — the 10-write invariant and INIT_DONE
   handshake; sysinfo layout field-exactness validated.
7. First real RPC responses through production recv paths.

### Known hardware-validation gates (unchanged, still open)

Invariant-TSC on the GA102 host, MMIO memory type on real BAR0, aperture
validation on real firmware (dynamic _CRS → unavailable fallback expected
on some AMI boards), DMA coherence/IOMMU state, GPU pre-quiescence before
WPR2 setup. The vendor oracle suite (966 tests, CI-enforced, run-536n) is
the regression baseline — any vendor-core patch must keep it green.


### Firmware acquisition facts (run-540n)

linux-firmware carries NO usable blob for the pin (mainline ga102: only
535.113.01/570.144). All supported releases come from NVIDIA .run packages
via tools/fetch-gsp-fw.py --version {580.178.04,620.73.04} — both pins
sha256-enforced. The 620.73.04 blob is only 17.4 MiB (fwimage 18,227,200 B,
radix3 total 18,272,256 B — 4x smaller than 580) and validates through the
production parse chain identically. OPERATIONAL GUIDANCE: the R620 boot
path is the lower-footprint option (~18 MiB initrd impact, 9 order-9 runs)
and is fully validated — consider it the primary target unless 580-specific
behavior is desired; both are first-class.

### Production-blob oracle results (run-539n — read before hardware)

The REAL 580.178.04 gsp_ga10x.bin (sha256 3b89a63f...) has been run through
the pinned nv_rs_core parse chain host-side: parses clean (17 sections),
R580 version validation passes, .fwsignature_ga10x present, boot_payload_sizes
succeeds (fwimage 74,985,472 B, radix3 75,141,120 B). **The parse chain needs
no further validation — it is production-proven.**

CRITICAL TRAP: BootId::from_pmc_boot(0x1620_00a1, 0x1620_0000) — the constant
in vendor unit tests — decodes boot42_arch 0x16 = TURING. GA102 silicon is
arch 0x17. If hardware day copies vendor test constants, signature selection
looks for .fwsignature_tu10x in a ga10x container and boot fails 0x25 with no
obvious cause. ALWAYS use the real PMC_BOOT_0/PMC_BOOT_42 register values;
confirm boot42_arch decodes 0x17 before proceeding.
