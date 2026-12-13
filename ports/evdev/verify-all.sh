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
    # kbd.rs is split in two: main's pointer ring (run-620, between
    # the two markers) is NOT rustfmt-clean on upstream/main itself
    # (verified: same rustfmt diff on the main-tree extract), so the
    # gate scopes fmt to this rung's regions only, as before.
    ("../../kernel/src/kbd.rs", "/// evdev record:", "/// Pointer evdev ring:"),
    ("../../kernel/src/kbd.rs", "/// /dev/input/event0 read source — one stamped record or None.", "/// E0 extended make code"),
    # Rebase note: the old virtio region (VinCfg/vinput_caps up to
    # `static mut VINQ`) is gone — the multi-device probe (run-620)
    # replaced it. The region below is this rung's new code on the
    # rebased tree: the legacy config reader + the caps helpers.
    ("../../kernel/src/virtio.rs", "/// Read one virtio-input config item", "/// Scale a raw ABS value"),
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
