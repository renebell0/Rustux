#!/bin/bash
# Record host-Linux tmpfs/ramfs behaviour inside a user+mount namespace.
# Output is the ground truth for the rust-anything record/diff of the
# tmpfs option parser + accounting port. Run: unshare -rm ./record-host.sh
set -u
D=/tmp/tmprec; rm -rf $D; mkdir -p $D/mnt
RAM_KB=$(awk '/MemTotal/{print $2}' /proc/meminfo)
echo "host MemTotal_kB=$RAM_KB"
sf() { stat -f -c "type=%T bsize=%s blocks=%b bfree=%f bavail=%a files=%c ffree=%d" "$1"; }
try() { # $1=desc $2=fstype $3=opts
  if mount -t "$2" -o "$3" none $D/mnt 2>/tmp/tmprec/err; then
    echo "OK   [$1] fstype=$2 opts='$3' :: $(sf $D/mnt)"
    umount $D/mnt
  else
    echo "FAIL [$1] fstype=$2 opts='$3' :: errno=$(cat /tmp/tmprec/err | head -1)"
  fi
}
try "defaults" tmpfs ""
try "size=1M" tmpfs "size=1M"
try "size=1024k" tmpfs "size=1024k"
try "size=1048576" tmpfs "size=1048576"
try "size=1g" tmpfs "size=1g"
try "size=1%" tmpfs "size=1%"
try "size=50%" tmpfs "size=50%"
try "size=0" tmpfs "size=0"
try "size=1x" tmpfs "size=1x"
try "size=" tmpfs "size="
try "size=-1M" tmpfs "size=-1M"
try "nr_inodes=7" tmpfs "nr_inodes=7"
try "nr_inodes=0" tmpfs "nr_inodes=0"
try "nr_blocks=256" tmpfs "nr_blocks=256"
try "nr_blocks=256,size=2M" tmpfs "nr_blocks=256,size=2M"
try "mode=0700" tmpfs "mode=0700"
try "mode=777" tmpfs "mode=777"
try "mode=888" tmpfs "mode=888"
try "mode=abc" tmpfs "mode=abc"
try "uid=1000,gid=1000" tmpfs "uid=1000,gid=1000"
try "uid=abc" tmpfs "uid=abc"
try "unknown=1" tmpfs "unknown=1"
try "nosuid" tmpfs "nosuid"
try "size=1M,mode=0700,nr_inodes=10" tmpfs "size=1M,mode=0700,nr_inodes=10"
try "size=1M,size=2M" tmpfs "size=1M,size=2M"
try "mpol=bind:0" tmpfs "mpol=bind:0"
try "ramfs-defaults" ramfs ""
try "ramfs-size=1M" ramfs "size=1M"
try "ramfs-mode=0700" ramfs "mode=0700"
try "ramfs-unknown=1" ramfs "unknown=1"
try "ramfs-nr_inodes=5" ramfs "nr_inodes=5"
# --- enforcement: write past size ---
mount -t tmpfs -o size=64K,nr_inodes=4 tmpfs $D/mnt
echo "--- enforcement size=64K nr_inodes=4: $(sf $D/mnt)"
dd if=/dev/zero of=$D/mnt/big bs=1024 count=65 2>/tmp/tmprec/dd1; echo "write 65K rc=$? : $(tail -1 /tmp/tmprec/dd1)"
ls -l $D/mnt/big 2>/dev/null | awk '{print "big size="$5}'
: > $D/mnt/a; : > $D/mnt/b; : > $D/mnt/c; echo "create a,b,c (3 inodes + big) rc=$?"
: > $D/mnt/d 2>/tmp/tmprec/e4; echo "create 4th extra file rc=$? : $(cat /tmp/tmprec/e4)"
truncate -s 100K $D/mnt/a 2>/tmp/tmprec/e5; echo "truncate a to 100K rc=$? : $(cat /tmp/tmprec/e5)"
stat -c "a size=%s" $D/mnt/a
echo "after: $(sf $D/mnt)"
# umount drops contents?
echo hi > $D/mnt/keepme; umount $D/mnt
mount -t tmpfs tmpfs $D/mnt; ls $D/mnt | wc -l; echo "files after remount (expect 0)"
umount $D/mnt
# remount resize
mount -t tmpfs -o size=1M tmpfs $D/mnt
mount -o remount,size=2M tmpfs $D/mnt && echo "remount size=2M ok: $(sf $D/mnt)"
mount -o remount,size=bad tmpfs $D/mnt 2>/tmp/tmprec/e6; echo "remount size=bad rc=$? : $(cat /tmp/tmprec/e6 | head -1)"
mount -o remount,unknown=1 tmpfs $D/mnt 2>/tmp/tmprec/e7; echo "remount unknown=1 rc=$? : $(cat /tmp/tmprec/e7 | head -1)"
umount $D/mnt
# ramfs: write past 1M despite size= option?
mount -t ramfs -o size=1M none $D/mnt
dd if=/dev/zero of=$D/mnt/big bs=1024 count=2048 2>/dev/null; echo "ramfs write 2M with size=1M rc=$? size=$(stat -c %s $D/mnt/big 2>/dev/null)"
echo "ramfs statfs: $(sf $D/mnt)"
umount $D/mnt
