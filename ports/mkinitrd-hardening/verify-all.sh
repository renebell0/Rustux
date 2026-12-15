#!/bin/sh
# mkinitrd-hardening gate (run-571).
#
# Run with the build lock held (team protocol):
#   bash ~/workspace/rustux-team/build-lock.sh acquire mkinitrd-hardening 3600
#   CARGO_BUILD_JOBS=1 sh ports/mkinitrd-hardening/verify-all.sh
#   bash ~/workspace/rustux-team/build-lock.sh release mkinitrd-hardening
#
# Steps: builder unit tests -> corpus regen -> reference record ->
# Rust host harness (cargo test runs cpio.rs's own unit tests) ->
# diff 100% -> byte-identical check vs the pre-hardening builder.
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

echo "== py_compile =="
python3 -m py_compile ../../tools/mkinitrd.py ref_parse.py gen_corpus.py record.py diff.py test_mkinitrd.py

echo "== builder unit tests =="
python3 test_mkinitrd.py

echo "== corpus + record =="
python3 gen_corpus.py
python3 record.py

echo "== rust host harness: unit tests (cpio.rs) =="
CARGO_BUILD_JOBS=1 cargo test -q --manifest-path hosttest/Cargo.toml

echo "== rust host harness: diff vs reference =="
CARGO_BUILD_JOBS=1 cargo build -q --manifest-path hosttest/Cargo.toml
python3 diff.py

echo "== byte-identical vs pre-hardening builder =="
OLD_REF="${MKINITRD_OLD_REF:-origin/main}"
# Both builders mirror kernel/user/gspfw relative to their own path,
# so run them from the same layout (tools/ + kernel symlink) or the
# old copy in /tmp would see an empty gspfw and differ spuriously.
rm -rf /tmp/mkinitrd-run571-layout
mkdir -p /tmp/mkinitrd-run571-layout/tools
git -C ../.. show "$OLD_REF:tools/mkinitrd.py" > /tmp/mkinitrd-run571-layout/tools/old.py
cp ../../tools/mkinitrd.py /tmp/mkinitrd-run571-layout/tools/new.py
ln -s "$(cd ../.. && pwd)/kernel" /tmp/mkinitrd-run571-layout/kernel
mkdir -p /tmp/mkinitrd-run571-fx
printf 'hello' > /tmp/mkinitrd-run571-fx/a.txt
printf '\x7fELFxxxx' > /tmp/mkinitrd-run571-fx/b.elf
chmod 755 /tmp/mkinitrd-run571-fx/b.elf
printf 'secret' > /tmp/mkinitrd-run571-fx/c.txt
chmod 644 /tmp/mkinitrd-run571-fx/a.txt /tmp/mkinitrd-run571-fx/c.txt
python3 -c "import gzip; gzip.open('/tmp/mkinitrd-run571-fx/d.gz','wb').write(b'Z'*100)"
ARGS="/tmp/mkinitrd-run571-fx/a.txt a.txt /tmp/mkinitrd-run571-fx/b.elf b.elf mode:0600:/tmp/mkinitrd-run571-fx/c.txt c.txt /tmp/mkinitrd-run571-fx/d.gz d.bin link:../b.elf mylink link:/bin/busybox bin/sh"
# shellcheck disable=SC2086
python3 /tmp/mkinitrd-run571-layout/tools/old.py $ARGS > /tmp/mkinitrd-run571-old.cpio
# shellcheck disable=SC2086
python3 /tmp/mkinitrd-run571-layout/tools/new.py $ARGS > /tmp/mkinitrd-run571-new.cpio
cmp /tmp/mkinitrd-run571-old.cpio /tmp/mkinitrd-run571-new.cpio
rm -rf /tmp/mkinitrd-run571-layout
echo "GATE PASSED: builder tests + record/diff 100% + byte-identical"
