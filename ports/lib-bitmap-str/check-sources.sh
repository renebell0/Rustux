#!/bin/bash
# Verify the harness copies are byte-identical to the Linux reference tree
# (v7.4-rc3), and that the verbatim extracts in vsprintf-bitmap.c / shims.c
# still match the cited upstream ranges.
#
# The reference tree (~/linux-ref) does NOT exist on this VM, so this
# script SKIPs with a note instead of failing: the provenance of every
# copied/extracted line is recorded in the file headers and in README.md
# (single files fetched from kernel.org, tag v7.4-rc3; the full tree was
# NOT cloned).  When $LINUX_REF is present the checks run for real.
set -u
fail=0
L=${LINUX_REF:-$HOME/linux-ref}
cd "$(dirname "$0")"

if [ ! -d "$L" ]; then
	echo "SKIP: no Linux reference tree at $L (see README.md for provenance)"
	exit 0
fi

for pair in "bitmap-str.c lib/bitmap-str.c" "bitmap.c lib/bitmap.c" \
	   "find_bit.c lib/find_bit.c" "kstrtox.c lib/kstrtox.c" \
	   "kstrtox.h lib/kstrtox.h" "ctype.c lib/ctype.c"; do
	set -- $pair
	if diff -q "$1" "$L/$2" > /dev/null; then
		echo "$2 identical"
	else
		echo "$2 DIFFERS"
		fail=1
	fi
done
for h in bitmap.h bitmap-str.h find.h hex.h; do
	if diff -q "linux/$h" "$L/include/linux/$h" > /dev/null; then
		echo "include/linux/$h identical"
	else
		echo "include/linux/$h DIFFERS"
		fail=1
	fi
done

# Verbatim extracts: re-extract the cited ranges from lib/vsprintf.c and
# the leaf files, apply the two documented mechanical adaptations, and
# require an exact match against the port files.
python3 - "$L" <<'PYEOF'
import sys

L = sys.argv[1]
ok = True

def read(p):
    with open(p) as f:
        return f.read().split('\n')

vs = read(L + '/lib/vsprintf.c')
def seg(a, b):
    return '\n'.join(vs[a-1:b])

blocks = [
    seg(216, 229), seg(230, 276), seg(278, 316), seg(460, 579),
    seg(595, 611), seg(621, 640), seg(641, 660), seg(681, 693),
    seg(695, 723), seg(1025, 1028), seg(1224, 1267), seg(1268, 1296),
]
want = '\n\n'.join(blocks) + '\n'
# Linkage-only adaptation: bitmap_string/bitmap_list_string lose `static`
# in the port so shims.c's kasprintf can call them.
want = want.replace('static noinline_for_stack\nchar *bitmap_string(',
                    'char *bitmap_string(')
want = want.replace('static noinline_for_stack\nchar *bitmap_list_string(',
                    'char *bitmap_list_string(')
# LP64 adaptation (documented in vsprintf-bitmap.c header): the
# #if BITS_PER_LONG==64 block is closed with #endif after put_dec();
# the #elif 32-bit branch is dead on this target and not extracted.
want = want.replace('\treturn put_dec_trunc8(buf, n);\n}\n',
                    '\treturn put_dec_trunc8(buf, n);\n}\n\n'
                    '#endif /* BITS_PER_LONG == 64 && BITS_PER_LONG_LONG == 64'
                    ' \u2014 LP64 only;\n'
                    '\t* the #elif 32-bit put_dec_full4 branch is dead on'
                    ' this target */\n', 1)

got = open('vsprintf-bitmap.c').read()
start = got.index('static const u16 decpair')
if got[start:] == want:
    print('lib/vsprintf.c extracts identical')
else:
    print('lib/vsprintf.c extracts DIFFER')
    ok = False

shims = open('shims.c').read()
checks = []
hexdump = read(L + '/lib/hexdump.c')
checks.append(('hex_to_bin', '\n'.join(hexdump[46:53])))
string_c = read(L + '/lib/string.c')
checks.append(('strncasecmp', '\n'.join(string_c[40:62])))
checks.append(('strnchrnul', '\n'.join(string_c[348:355])))
libfs = read(L + '/fs/libfs.c')
checks.append(('memory_read_from_buffer', '\n'.join(libfs[1185:1201])))
mmutil = read(L + '/mm/util.c')
checks.append(('memdup_user_nul signature', 'void *memdup_user_nul(const void __user *src, size_t len)'))
checks.append(('memdup_user_nul body', '\tif (copy_from_user(p, src, len)) {'))
for name, text in checks:
    if text in shims:
        print('shims.c: %s identical' % name)
    else:
        print('shims.c: %s DIFFERS' % name)
        ok = False

sys.exit(0 if ok else 1)
PYEOF
[ $? -ne 0 ] && fail=1
exit $fail
