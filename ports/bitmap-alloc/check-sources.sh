#!/bin/bash
# Verify the harness copies against their sources.
#
# There is no ~/linux-ref tree on this machine (see the rung report), so
# the reference here is the already-extracted unit in ports/lib-bitmap
# (base v7.4-rc3 as extracted there):
#   - bitmap_alloc.c's function bodies == lib/bitmap.c lines 753-816.
#   - linux/ shims == ports/lib-bitmap/linux/*, EXCEPT linux/slab.h,
#     which adds exactly the MODEL_MAX_BYTES cap (see below).
set -u
fail=0
cd "$(dirname "$0")"

# 1. The extracted span: everything after the 28-line header+includes in
# bitmap_alloc.c must equal ports/lib-bitmap/bitmap.c lines 753-816.
span=$(tail -n +29 bitmap_alloc.c)
ref=$(sed -n '753,816p' ../lib-bitmap/bitmap.c)
if [ "$span" = "$ref" ]; then
  echo "bitmap_alloc.c span identical to ports/lib-bitmap/bitmap.c:753-816"
else
  echo "bitmap_alloc.c span DIFFERS from ports/lib-bitmap/bitmap.c:753-816"
  diff <(echo "$span") <(echo "$ref") | head -20
  fail=1
fi

# 2. linux/ shims identical, except slab.h's MODEL_MAX_BYTES cap.
for h in $(ls ../lib-bitmap/linux/); do
  if [ "$h" = "slab.h" ]; then continue; fi
  if diff -q "linux/$h" "../lib-bitmap/linux/$h" > /dev/null; then
    echo "linux/$h identical"
  else
    echo "linux/$h DIFFERS"
    fail=1
  fi
done
# slab.h: only additions, and every added line belongs to the cap block.
if python3 - "$@" <<'PYEOF'
import difflib, sys
ref = open('../lib-bitmap/linux/slab.h').read().splitlines()
mine = open('linux/slab.h').read().splitlines()
sm = difflib.SequenceMatcher(a=ref, b=mine)
ok = True
for tag, i1, i2, j1, j2 in sm.get_opcodes():
    if tag == 'equal':
        continue
    if tag != 'insert':
        print(f"slab.h: unexpected {tag} (ref {i1}:{i2} mine {j1}:{j2})")
        ok = False
        continue
    block = mine[j1:j2]
    if not any('MODEL_MAX_BYTES' in l for l in block):
        print(f"slab.h: insert block without MODEL_MAX_BYTES: {block!r}")
        ok = False
        continue
    for line in block:
        s = line.strip()
        if (s.startswith('/*') or s.startswith('*') or s == ''
                or s.startswith('#define') or s.startswith('if (')
                or s == 'return NULL;' or 'MODEL_MAX_BYTES' in s):
            continue
        print(f"slab.h: added line outside the cap block: {line!r}")
        ok = False
sys.exit(0 if ok else 1)
PYEOF
then
  echo "linux/slab.h identical except the MODEL_MAX_BYTES cap"
else
  fail=1
fi

exit $fail
