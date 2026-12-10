#!/bin/bash
# Record host-Linux /sys attribute values. Output is the ground truth
# for the formatter table checks in ports/sysfs/selftest.c (the values
# themselves come from the host kernel; the formatters only pin the
# byte layout: "0x%04x", "xx:xx:...", "major:minor", "0-N").
# Run: ./record-host.sh > host-record.txt (no privileges needed).
set -u
for f in /sys/class/net/lo/address /sys/class/net/lo/mtu \
         /sys/class/net/lo/type /sys/class/net/lo/flags \
         /sys/class/net/lo/ifindex /sys/class/net/lo/operstate \
         /sys/devices/system/cpu/online /sys/devices/system/cpu/possible \
         /sys/block/loop0/dev /sys/block/loop0/size \
         /sys/block/loop0/removable /sys/block/loop0/ro; do
    if [ -r "$f" ]; then
        printf '%s=%s\n' "$f" "$(cat "$f")"
    else
        printf '%s=MISSING\n' "$f"
    fi
done
for f in /sys/kernel/ostype /sys/kernel/osrelease /sys/kernel/version \
         /sys/kernel/uevent_seqnum; do
    if [ -r "$f" ]; then
        printf '%s=%s\n' "$f" "$(cat "$f")"
    else
        printf '%s=MISSING (container view hides /sys/kernel)\n' "$f"
    fi
done
echo "host nproc=$(nproc)"
