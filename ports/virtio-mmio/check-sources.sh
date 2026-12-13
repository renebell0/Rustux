#!/bin/sh
# check-sources: the reference is the virtio spec, not a Linux tree
# (~/linux-ref does not exist here). Pin the spec-mandated anchors
# in the C reference itself, so a drifted constant fails the gate.
set -e
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$file" 2>/dev/null; then
        echo "DRIFT: $label ($file)"
        fails=$((fails + 1))
    fi
}
check SPEC.md '0x74726976 ("virt")' 'magic value'
check SPEC.md '| 0x004 | Version' 'version register'
check SPEC.md '| 0x050 | QueueNotify' 'queue notify'
check SPEC.md '| 0x060 | InterruptStatus' 'interrupt status'
check SPEC.md '| 0x064 | InterruptACK' 'interrupt ack'
check SPEC.md '| 0x070 | Status' 'status register'
check SPEC.md '| 0x0fc | ConfigGeneration' 'config generation'
check SPEC.md 'VIRTIO_F_VERSION_1 (feature bit 32)' 'version_1 feature'
check core/mmio_model.inc '#define MMIO_MAGIC      0x74726976u' 'magic const'
check core/mmio_model.inc '#define MMIO_R_QNOTIFY  0x050u' 'notify offset'
check core/mmio_model.inc '#define MMIO_R_IRQST    0x060u' 'irq status offset'
check core/mmio_model.inc '#define MMIO_R_IRQACK   0x064u' 'irq ack offset'
check core/mmio_model.inc '#define MMIO_R_STATUS   0x070u' 'status offset'
check core/mmio_model.inc '#define MMIO_R_CFGGEN   0x0fcu' 'config gen offset'
check core/mmio_model.inc '#define MMIO_R_CFG      0x100u' 'config offset'
check core/mmio_model.inc 'off <= MMIO_R_CFG + MMIO_CFG_BYTES - 4' 'config bounds guard'
check core/mmio_model.inc 'if (v & MMIO_S_FEATOK)' 'features_ok enforcement'
check core/mmio_model.inc 'ndesc >= 4' 'chain length cap'
if [ "$fails" -eq 0 ]; then
    echo "check-sources: spec anchors intact"
fi
exit $fails
