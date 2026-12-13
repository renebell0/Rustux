#!/bin/bash
# End-to-end: source identity, C harness build + selftest, record,
# Rust build, differential replay, gate.
#
# Build flags that matter (learned the hard way):
#  -I. ONLY, never -Ilinux: with -Ilinux the shims shadow glibc's
#  <stdarg.h>/<string.h> and the build breaks.
#  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 + -fno-builtin-snprintf etc:
#  gcc otherwise rewrites the kernel snprintf/sprintf calls to
#  glibc __snprintf_chk, which aborts on the %n corpus cases.
#  -Wl,-Bsymbolic-functions: the .so redefines libc names (snprintf,
#  sprintf, vsnprintf, ...); without it the dynamic linker binds the
#  harness's own calls to glibc's versions (interposition).
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"

./check-sources.sh

# C side sanity: everything compiles and the selftest passes.
CFLAGS="-O1 -w -I. -DCONFIG_64BIT=1 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-builtin-snprintf -fno-builtin-sprintf -fno-builtin-vsnprintf -fno-builtin-vsprintf -fno-builtin-vscnprintf"
# shellcheck disable=SC2086
cc $CFLAGS -o /tmp/lib-vsprintf-selftest selftest.c wrappers.c lib/vsprintf.c lib/kstrtox.c string_helpers.c hexdump.c ctype.c uuid.c siphash.c timeconv.c errname.c
/tmp/lib-vsprintf-selftest

# Build the reference .so for rust-anything.
mkdir -p rust/wrappers-rs/.rust-anything
SOFLAGS="-O2 -fPIC -shared -w -I. -DCONFIG_64BIT=1 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-builtin-snprintf -fno-builtin-sprintf -fno-builtin-vsnprintf -fno-builtin-vsprintf -fno-builtin-vscnprintf -Wl,-Bsymbolic-functions"
# shellcheck disable=SC2086
gcc $SOFLAGS -o rust/wrappers-rs/.rust-anything/original.so wrappers.c lib/vsprintf.c lib/kstrtox.c string_helpers.c hexdump.c ctype.c uuid.c siphash.c timeconv.c errname.c

# Ubuntu's gcc defaults to _FORTIFY_SOURCE=3: any missed -D_FORTIFY_SOURCE=0
# silently rewrites snprintf/memcpy/strcpy calls to glibc __*_chk, which
# (a) segfaults on the %s-with-bad-pointer corpus cases instead of printing
# "(efault)" and (b) diverges from the kernel functions elsewhere.
# __stack_chk_fail (stack protector) is the only _chk symbol allowed.
if nm -D rust/wrappers-rs/.rust-anything/original.so | grep -E ' _*chk@' | grep -v __stack_chk_fail | grep -q .; then
  echo "FATAL: fortified _chk symbols in original.so (fortify flags missed):" >&2
  nm -D rust/wrappers-rs/.rust-anything/original.so | grep -E ' _*chk@' >&2
  exit 1
fi

# rust-anything REBUILDS original.so itself at record time (cc + $CFLAGS,
# defaults -shared -fPIC -O1 -w -lm): the flags above must reach it too,
# or the recording is done against a fortified .so (197/531 SIGSEGV).
export CFLAGS="-I. -DCONFIG_64BIT=1 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-builtin-snprintf -fno-builtin-sprintf -fno-builtin-vsnprintf -fno-builtin-vsprintf -fno-builtin-vscnprintf -Wl,-Bsymbolic-functions"
cd rust/wrappers-rs
python3 -c "
import json
p = 'rust-anything.json'
cfg = json.load(open(p))
import os
cfg['root'] = os.path.realpath(os.path.join(os.getcwd(), '..', '..'))
json.dump(cfg, open(p, 'w'), indent=2)
"
rust-anything record . 2>&1 | head -1
rust-anything build . 2>&1 | tail -1
rust-anything diff . 2>&1 | tail -2
rust-anything gate . 2>&1 | tail -3
