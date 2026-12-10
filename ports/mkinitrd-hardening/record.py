#!/usr/bin/env python3
"""Record: run the independent reference parser (ref_parse.py) over
every corpus archive and write record.json — the expected verdicts
the Rust reader must match, case for case."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ref_parse  # noqa: E402


def main():
    corpus = os.path.join(HERE, "corpus")
    record = {}
    for name in sorted(os.listdir(corpus)):
        if not name.endswith(".cpio"):
            continue
        with open(os.path.join(corpus, name), "rb") as f:
            img = f.read()
        record[name] = ref_parse.verdicts(img)
    out = os.path.join(HERE, "record.json")
    with open(out, "w") as f:
        json.dump(record, f, indent=1, sort_keys=True)
    print("record: %d cases -> %s" % (len(record), out))


if __name__ == "__main__":
    main()
