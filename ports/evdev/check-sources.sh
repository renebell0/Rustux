#!/bin/bash
# check-sources.sh — provenance for ports/evdev.
# This port has NO upstream C tree: ~/linux-ref does not exist on
# this machine, and the rung brief forbids cloning Linux without the
# coordinator's say-so. The two implementations here (model.py and
# ref_evdev.c) are independent of each other and of the kernel Rust,
# both written from the spec summary in README.md, which itself is
# grounded in:
#   - /usr/include/linux/input.h + input-event-codes.h (host UAPI
#     headers: ioctl numbers, EV_* / KEY_* / LED_* constants,
#     EV_MAX/KEY_MAX/LED_MAX, struct input_id/input_event)
#   - the virtio specification, "Input Device" section (config
#     selects: ID_NAME 0x01, ID_DEVIDS 0x03, EV_BITS 0x11 with
#     subsel = event type -> that type's bitmap, ABS_INFO 0x12 with
#     subsel = axis; select@0, subsel@1, size@2, payload@8;
#     virtio_input_event {u16 type, u16 code, u32 value}). The
#     per-type bitmaps come from EV_BITS + subsel, per
#     drivers/virtio/virtio_input.c (v7.4-rc3) — the earlier
#     KEYBITS 0x12 / LEDBITS 0x16 selects were wrong: 0x12 is
#     ABS_INFO in include/uapi/linux/virtio_input.h.
#   - drivers/input/evdev.c semantics as summarized in README.md
#     (SYN framing, grab, key/LED state, read chunking, FIONREAD)
#   - drivers/input/serio/atkbd.c + drivers/virtio/virtio_input.c
#     behavior as summarized in README.md (set-1/E0 keycodes,
#     input_sync-after-batch, LED handling)
# No file was copied from a Linux tree. The kernel-side code is the
# third implementation; agreement between the three is the evidence.
set -euo pipefail
cd "$(dirname "$0")"
grep -q "linux/input.h" README.md || { echo "README must cite UAPI headers"; exit 1; }
grep -q "virtio" README.md || { echo "README must cite the virtio spec"; exit 1; }
test -f model.py && test -f ref_evdev.c && test -f diff.py
echo "check-sources: provenance declared, no linux-ref needed"
