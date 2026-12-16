#!/bin/bash
# Scripted distro session (run-distro-test only, run-657): real
# bash + busybox applets against the live kernel, then an orphan
# whose adoption/reap by pid 1 the supervisor log must show.
# Shipped as a file, not a -c string: exec strings cap at 256 B.
set -e
echo DISTRO-SESSION-1
uname -a
hostname
id
pwd
ls /bin | head -5
cat /etc/motd
grep -E ' /proc proc | /dev devtmpfs | /run tmpfs ' /proc/mounts
mkdir -p /tmp/distro-check
echo coreutils-ok > /tmp/distro-check/f
cat /tmp/distro-check/f
cp /tmp/distro-check/f /tmp/distro-check/g
rm -rf /tmp/distro-check
ps | head -5
df / | tail -1
( (echo DISTRO-ORPHAN-RAN; sleep 1; echo DISTRO-ORPHAN-EXIT) & )
echo DISTRO-ORPHAN-SPAWNED
sleep 3
echo DISTRO-SESSION-1-OK
