#!/bin/bash
# ports/evdev gate (host side; needs no build lock, no linux-ref):
#  1. model generates cases + expected outputs
#  2. independent C reference replays them; diff must be 100%
#  3. evtest.c compiles clean under -Wall -Wextra (syntax + warnings)
#  4. rustfmt clean on the NEW code regions (the base is not
#     rustfmt-clean under 1.100.1 — e.g. kbd.rs e0_seq and most of
#     virtio.rs already differ — so whole-file cmp would fail on
#     pre-existing lines; the regions below are exactly this rung's
#     new top-level items, extracted and formatted standalone)
# The cargo/clippy/make-run parts of the gate need the build lock
# and run outside this script; see README.md.
set -euo pipefail
cd "$(dirname "$0")"
export LC_ALL=C

python3 diff.py

cc -fsyntax-only -Wall -Wextra ../../kernel/user/evtest.c
echo "evtest.c: syntax clean (-Wall -Wextra)"

export PATH="$HOME/.cargo/bin:$PATH"
python3 - "$@" <<'EOF'
import subprocess, sys
def extract(path, start, end):
    lines = open(path).read().splitlines(keepends=True)
    s = next(i for i, l in enumerate(lines) if l.startswith(start))
    e = next(i for i, l in enumerate(lines) if l.startswith(end))
    assert s < e, (path, start, end)
    # trailing blank lines are file layout, not region formatting
    return "".join(lines[s:e]).rstrip("\n") + "\n"
regions = [
    ("../../kernel/src/kbd.rs", "/// evdev record:", "/// E0 extended make code"),
    ("../../kernel/src/virtio.rs", "/// One virtio-input config port", "static mut VINQ"),
]
for path, start, end in regions:
    src = extract(path, start, end)
    open("/tmp/evdev-region.rs", "w").write(src)
    r = subprocess.run(["rustfmt", "--edition", "2021", "--check",
                        "/tmp/evdev-region.rs"], capture_output=True, text=True)
    if r.returncode != 0:
        print("fmt DIFFERS in region of", path, "starting:", start)
        print(r.stdout[:3000])
        sys.exit(1)
    print("fmt clean (region): %s :: %s" % (path, start))
EOF
echo "evdev port gate: PASSED"
