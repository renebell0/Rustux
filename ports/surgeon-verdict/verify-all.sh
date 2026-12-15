#!/bin/bash
# run-647/run-655: record -> port -> diff -> gate (rust-anything 5.2.0).
# cases.jsonl + recorded-from.json are the committed recording of
# verdict.c; host_record.c additionally enumerates the full decision
# grid (424 cases) against the C oracle for eyeball/diff use.
set -euo pipefail
export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 -c "
import json, os
c=json.load(open('rust/surgeon-verdict-rs/rust-anything.json'))
c['root']=os.getcwd()
json.dump(c,open('rust/surgeon-verdict-rs/rust-anything.json','w'),indent=2)
"
gcc -O2 -o /tmp/surgeon_verdict_record verdict.c host_record.c
echo "grid record: $(/tmp/surgeon_verdict_record | wc -l) cases"
mkdir -p rust/surgeon-verdict-rs/.rust-anything
gcc -O2 -fPIC -shared -o rust/surgeon-verdict-rs/.rust-anything/original.so verdict.c
(cd rust/surgeon-verdict-rs && rust-anything record . 2>&1 | tail -2 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
