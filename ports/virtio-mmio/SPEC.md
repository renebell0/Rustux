# virtio-mmio — differential port spec

Reference: **virtio 1.x specification, section 4.2 "Virtio Over MMIO"**
(OASIS, virtio-spec). No Linux source tree was used: `~/linux-ref`
does not exist on this machine and was not cloned (coordinator rule).
The C reference in `core/` is written from the register table and the
normative statements below; the Rust port in `rust/` re-implements the
same text. Both sides are checked against this document, not against
`drivers/virtio/virtio_mmio.c`.

## Register layout (modern interface, Version 2)

All registers are 32-bit, little-endian, 32-bit aligned. The driver
MUST only use 32-bit wide aligned reads/writes on the control
registers, MUST NOT access locations not in this table, MUST NOT write
read-only registers, MUST NOT read write-only registers.

| Off   | Name             | Dir | Meaning |
| ----- | ---------------- | --- | ------- |
| 0x000 | MagicValue       | R   | 0x74726976 ("virt") |
| 0x004 | Version          | R   | 0x2 for virtio 1.0+ (0x1 = legacy interface) |
| 0x008 | DeviceID         | R   | virtio device type (2 = block) |
| 0x00c | VendorID         | R   | virtio vendor (0x1af4) |
| 0x010 | DeviceFeatures   | R   | feature word selected by DeviceFeaturesSel |
| 0x014 | DeviceFeaturesSel| W   | feature word selector (0 = bits 0-31, 1 = bits 32-63) |
| 0x020 | DriverFeatures   | W   | accepted feature word selected by DriverFeaturesSel |
| 0x024 | DriverFeaturesSel| W   | driver feature word selector |
| 0x030 | QueueSel         | W   | virtual queue index |
| 0x034 | QueueNumMax      | R   | max queue size for the selected queue (0 = no such queue) |
| 0x038 | QueueNum         | W   | virtual queue size |
| 0x044 | QueueReady       | RW  | 1 = queue ready for use |
| 0x050 | QueueNotify      | W   | write queue index to notify the device |
| 0x060 | InterruptStatus  | R   | bit 0 = used-ring update, bit 1 = config change |
| 0x064 | InterruptACK     | W   | write bit mask to acknowledge interrupts |
| 0x070 | Status           | RW  | device status byte (32-bit register) |
| 0x080 | QueueDescLow     | W   | descriptor table address, low 32 bits |
| 0x084 | QueueDescHigh    | W   | descriptor table address, high 32 bits |
| 0x090 | QueueDriverLow   | W   | available ring address, low 32 bits |
| 0x094 | QueueDriverHigh  | W   | available ring address, high 32 bits |
| 0x0a0 | QueueDeviceLow   | W   | used ring address, low 32 bits |
| 0x0a4 | QueueDeviceHigh  | W   | used ring address, high 32 bits |
| 0x0fc | ConfigGeneration | R   | config atomicity counter |
| 0x100+| Config           | RW  | device-specific configuration space |

## Status byte bits

ACKNOWLEDGE=1, DRIVER=2, DRIVER_OK=4, FEATURES_OK=8,
DEVICE_NEEDS_RESET=0x40 (device-set), FAILED=0x80.

## Device initialization sequence (spec 3.1)

1. Reset the device (write 0 to Status).
2. Set ACKNOWLEDGE, then DRIVER.
3. Read device features (both pages), write back the accepted subset;
   the device MUST support VIRTIO_F_VERSION_1 (feature bit 32) for a
   virtio 1.x driver, else the driver MUST fail the device.
4. Set FEATURES_OK; read Status back — if FEATURES_OK is not set, the
   device refused the feature set and the driver MUST fail it.
5. Set up queues (QueueSel, QueueNum, QueueDesc/Driver/Device
   addresses, QueueReady=1), read device config.
6. Set DRIVER_OK.

## Model choices (unspecified by the spec, pinned here)

These are the places the spec leaves device behaviour open; the C
reference and the Rust port agree on them exactly, and the kernel
model (`kernel/src/virtio_mmio.rs`) mirrors them:

- **Version 1 (legacy)**: the legacy layout (GuestPageSize 0x028,
  QueuePFN 0x044, QueueAlign 0x040) is NOT implemented. A device
  reporting Version 1 or any version other than 2 is refused by
  `drv_probe` (returns 0). Linux supports legacy; this rung covers
  the modern interface only, documented as a scope limit.
- **QueueNum validity**: a queue is ready-able only when
  1 <= QueueNum <= QueueNumMax and QueueNum is a power of two, and
  the three ring addresses are all nonzero. Writing QueueReady=1
  otherwise leaves QueueReady at 0 (the driver must check the
  readback). QueueNum itself is stored as written.
- **FEATURES_OK enforcement**: on a Status write with FEATURES_OK
  set, the device keeps the bit only when the accepted feature set
  is a subset of the offered set on both pages AND
  VIRTIO_F_VERSION_1 (bit 32) was accepted; otherwise the bit is
  dropped. This is the observable half of "the device refused".
- **Reset (Status=0)**: clears Status, all QueueReady bits, the
  accepted feature set, InterruptStatus, and the device-side
  avail/used shadows. Ring addresses and QueueNum values are kept
  (they are re-published by the driver on re-init).
- **InterruptStatus**: bit 0 set when a queue step completes at
  least one entry; bit 1 set when the config generation bumps.
  InterruptACK clears exactly the bits written. Reading
  InterruptStatus never clears it.
- **Config space**: 256 bytes. Capacity (u64 at +0) is read-only —
  writes to bytes 0..8 are ignored. Any other accepted config write
  bumps ConfigGeneration and sets InterruptStatus bit 1. The
  generation double-read (`drv_cfg_read`) retries up to 3 times on
  a generation change, then fails.
- **QueueNotify**: writing a queue index processes that queue
  synchronously (the model IS the device). A notify for a
  non-ready or nonexistent queue is ignored.
- **Split virtqueue (block)**: descriptor chains of 2 (FLUSH:
  header + status) or 3 (IN/OUT: header + data + status) entries,
  max chain length 4. Malformed chains (too long, descriptor
  address+length outside the ring memory, sector out of range,
  unknown request type) complete with status VIRTIO_BLK_S_IOERR
  (1) and used length 0 — the device never stalls the queue.
  Used length is the data length for IN, 0 for OUT/FLUSH.
  Status byte 0 = VIRTIO_BLK_S_OK.
- **Reserved offsets**: reads return 0, writes are ignored.
- **Config churn test hook**: `cfg_churn` set makes every read of
  ConfigGeneration increment it, so `drv_cfg_read` deterministically
  fails after its retries. Test-only; a real device never does this.

## virtio-blk config (spec 5.2)

capacity u64 @+0, size_max u32 @+8, seg_max u32 @+12,
geometry (cylinders u16, heads u8, sectors u8) @+16,
blk_size u32 @+20. Request header: type u32, ioprio u32,
sector u64 (16 bytes); status byte follows at +16.
Types: IN=0, OUT=1, FLUSH=4. Features: SIZE_MAX=1,
FLUSH=9, DISCARD=13 (page 0); VERSION_1=32 (page 1 bit 0).

## Discovery (out of scope for the port, in the kernel driver)

On x86 QEMU the q35 machine has no virtio-bus, so
`-device virtio-blk-device` is rejected there; the microvm machine
and ARM virt expose virtio-mmio devices via ACPI as devices with
_HID "LNRO0005" and a _CRS with a Memory32Fixed base and an
Interrupt. The kernel driver discovers those through the DSDT
(`amlparse` extension) and falls back to the in-kernel spec model
for the conformance selftest.
