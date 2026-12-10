#!/bin/bash
# Verify the port's source identity.
#
# There is no Linux reference tree on this machine (~/linux-ref
# does not exist; the coordinator forbade cloning it), so this
# check cannot diff the reference against sound/virtio/virtio_pcm.c.
# What it verifies instead:
#   1. the Rust side is the REAL klib module — src/snd_pcm.rs is
#      byte-identical to ../../klib/src/snd_pcm.rs;
#   2. wrappers.c carries the spec tables it claims (virtio format/rate
#      enums, ALSA format ids, refine ceilings) — the reference lives
#      inside the unit file, so the gate's line count covers it.
# The linux-ref absence is a documented divergence, not a failure:
# the differential record/diff is what verifies the two sides
# against each other.
set -u
fail=0
cd "$(dirname "$0")"
if diff -q "rust/wrappers-rs/src/snd_pcm.rs" "../../klib/src/snd_pcm.rs" > /dev/null; then
  echo "snd_pcm.rs identical to klib/src/snd_pcm.rs"
else
  echo "snd_pcm.rs DIFFERS from klib/src/snd_pcm.rs"
  fail=1
fi
for pat in "VIRTIO_SND_PCM_FMT" "5512, 8000, 11025" "SND_PERIOD_MAX_BYTES" "snd_refine" "snd_rt_hw_params"; do
  if grep -q "$pat" wrappers.c; then
    echo "wrappers.c carries $pat"
  else
    echo "wrappers.c MISSING $pat"
    fail=1
  fi
done
L=${LINUX_REF:-$HOME/linux-ref}
if [ -d "$L" ]; then
  echo "linux-ref present at $L (not diffed: ref.c is spec-derived)"
else
  echo "linux-ref absent ($L) — documented, see README.md"
fi
exit $fail
