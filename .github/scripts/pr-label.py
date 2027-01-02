#!/usr/bin/env python3
"""Apply area:* and size/* labels to a pull request, without pull_request_target.

Trust model (GitHub's two-workflow pattern):
  stage 1 (.github/workflows/pr-label-request.yml, `pull_request`, read-only
           token, no secrets) uploads an artifact containing ONLY the PR number.
  stage 2 (.github/workflows/pr-label-apply.yml, `workflow_run`, write token)
           checks out the default branch, so this script and .github/labeler.yml
           are the trusted copies from main. The artifact is untrusted data: the
           number is validated, the PR's head SHA must equal the workflow_run
           head SHA, and every fact used for labeling (changed files, branch
           name, additions/deletions) is re-fetched from the GitHub API here.
           Nothing from the fork is checked out or executed.

Label semantics mirror the previous actions/labeler + pr-size-labeler setup:
  - any-glob-to-any-file / any-glob-to-all-files / head-branch rules from
    .github/labeler.yml, with changed-files-labels-limit (over the limit, all
    changed-files labels are skipped; branch labels still apply)
  - sync: managed labels (the area:* labels defined in labeler.yml and the
    size/* labels) that no longer match are removed
  - size from additions+deletions, ignoring generated/vendored files

Stdlib only. Run with --self-test for the fixture tests.
"""
import json
import os
import re
import sys
import urllib.parse
import urllib.request

SIZE_LABELS = [("size/XS", 10), ("size/S", 100), ("size/M", 500),
               ("size/L", 1000), ("size/XL", None)]
SIZE_IGNORE = ["Cargo.lock", "**/Cargo.lock", "vendor/**", "*.img", "**/*.img",
               "*.elf", "**/*.elf", "initrd.cpio", "**/initrd.cpio",
               "esp.img", "**/esp.img"]


def glob_regex(glob):
    """minimatch-style glob -> regex: ** crosses /, * and ? do not."""
    out, i = [], 0
    while i < len(glob):
        c = glob[i]
        if glob.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3
        elif glob.startswith("/**", i) and i + 3 == len(glob):
            out.append("(?:/.*)?"); i += 3
        elif glob.startswith("**", i):
            out.append(".*"); i += 2
        elif c == "*":
            out.append("[^/]*"); i += 1
        elif c == "?":
            out.append("[^/]"); i += 1
        elif c == "[":
            j = glob.index("]", i)
            out.append(glob[i:j + 1]); i = j + 1
        else:
            out.append(re.escape(c)); i += 1
    return re.compile("^" + "".join(out) + "$")


def parse_labeler_yml(text):
    """Parse the labeler.yml subset this repo uses (no YAML dependency).

    Returns (limit, rules) where rules maps label -> {"any": [globs],
    "all": [globs], "branch": [regexes]}.
    """
    limit, rules, label, mode = None, {}, None, None
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^changed-files-labels-limit:\s*(\d+)$", line)
        if m:
            limit = int(m.group(1)); continue
        m = re.match(r'^"([^"]+)":$', line) or re.match(r"^([^:\s][^:]*):$", line)
        if m:
            label = m.group(1)
            rules[label] = {"any": [], "all": [], "branch": []}
            mode = None; continue
        if label is None:
            continue
        m = re.search(r"any-glob-to-any-file:\s*\[(.*)\]", line)
        if m:
            rules[label]["any"] += re.findall(r'"([^"]*)"', m.group(1)); continue
        m = re.search(r"any-glob-to-all-files:\s*\[(.*)\]", line)
        if m:
            rules[label]["all"] += re.findall(r'"([^"]*)"', m.group(1)); continue
        m = re.search(r"head-branch:\s*\[(.*)\]", line)
        if m:
            rules[label]["branch"] += re.findall(r'"([^"]*)"', m.group(1)); continue
        # Multi-line list forms: "- any-glob-to-any-file:" then "- glob" items.
        m = re.search(r"(any-glob-to-any-file|any-glob-to-all-files|head-branch):\s*$", line)
        if m:
            mode = {"any-glob-to-any-file": "any",
                    "any-glob-to-all-files": "all",
                    "head-branch": "branch"}[m.group(1)]
            continue
        m = re.match(r'^\s*-\s*"?([^"\s]+)"?\s*$', line)
        if m and mode:
            rules[label][mode].append(m.group(1)); continue
        if re.match(r"^\s*-\s*(changed-files|head-branch):", line):
            mode = None
    return limit, rules


def compute_labels(rules, limit, files, head_branch):
    """files: list of paths. Returns the set of area labels to apply."""
    from_files, from_branch = set(), set()
    for label, rule in rules.items():
        any_res = [glob_regex(g) for g in rule["any"]]
        all_res = [glob_regex(g) for g in rule["all"]]
        if any_res and any(r.match(f) for f in files for r in any_res):
            from_files.add(label)
        if all_res and files and all(any(r.match(f) for r in all_res) for f in files):
            from_files.add(label)
        if any(re.search(p, head_branch) for p in rule["branch"]):
            from_branch.add(label)
    if limit is not None and len(from_files) > limit:
        from_files = set()
    return from_files | from_branch


def size_label(changed):
    """changed: list of (filename, additions, deletions)."""
    ignore = [glob_regex(g) for g in SIZE_IGNORE]
    total = sum(a + d for name, a, d in changed
                if not any(r.match(name) for r in ignore))
    for label, cap in SIZE_LABELS:
        if cap is None or total <= cap:
            return label, total
    raise AssertionError


def api(method, path, token, payload=None):
    req = urllib.request.Request(
        "https://api.github.com" + path, method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "rustux-pr-label"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = resp.read()
        return json.loads(body) if body else None


def main():
    token = os.environ["GH_TOKEN"]
    repo = os.environ["REPO"]                      # owner/name, from the event
    head_sha = os.environ["HEAD_SHA"]              # workflow_run.head_sha
    with open(os.environ.get("PR_NUMBER_FILE", "pr-number.txt")) as fh:
        raw = fh.read().strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", raw):
        sys.exit(f"refusing untrusted PR number: {raw!r}")
    number = int(raw)

    pr = api("GET", f"/repos/{repo}/pulls/{number}", token)
    if pr["head"]["sha"] != head_sha:
        sys.exit("PR head does not match workflow_run head; refusing to label")
    if pr["state"] != "open":
        print(f"PR #{number} is {pr['state']}; nothing to do")
        return

    changed, page = [], 1
    while True:
        batch = api("GET", f"/repos/{repo}/pulls/{number}/files"
                           f"?per_page=100&page={page}", token)
        changed += [(f["filename"], f["additions"], f["deletions"]) for f in batch]
        if len(batch) < 100:
            break
        page += 1

    with open(".github/labeler.yml") as fh:
        limit, rules = parse_labeler_yml(fh.read())
    wanted = compute_labels(rules, limit, [c[0] for c in changed],
                            pr["head"]["ref"])
    size, total = size_label(changed)
    wanted.add(size)
    managed = set(rules) | {label for label, _ in SIZE_LABELS}
    current = {label["name"] for label in pr["labels"]}

    add = sorted(wanted - current)
    remove = sorted((current & managed) - wanted)
    print(f"PR #{number}: {len(changed)} files, size {total} -> {size}; "
          f"add {add}, remove {remove}")
    if add:
        api("POST", f"/repos/{repo}/issues/{number}/labels", token,
            {"labels": add})
    for label in remove:
        api("DELETE", f"/repos/{repo}/issues/{number}/labels/"
                      + urllib.parse.quote(label, safe=""), token)


def self_test():
    with open(".github/labeler.yml") as fh:
        limit, rules = parse_labeler_yml(fh.read())
    assert limit == 5, limit
    assert len(rules) == 19, sorted(rules)
    cases = [
        # (files, branch, expected area labels)
        (["kernel/src/net.rs", "kernel/user/tcptest.c"], "rung/tcp-x",
         {"area: net"}),
        ([".github/workflows/labeler.yml"], "rung/labeler-x", {"area: ci"}),
        (["docs/a.md", "README.md"], "docs/x", {"area: docs"}),
        (["kernel/src/user.rs", "kernel/user/usernstest.c", "HANDOVER.md"],
         "rung/ns-get-parent", {"area: syscall"}),
        (["klib/src/lib.rs"], "klib/fix", {"area: klib"}),
        (["kernel/src/mm.rs", "klib/src/lib.rs"], "rung/mm-x", {"area: mm"}),
        (["ports/foo/main.c"], "ports/foo", {"area: ports"}),
        (["kernel/src/cpu.rs"], "rung/boot-x", {"area: boot"}),
        (["random.txt"], "feature/x", set()),
    ]
    for files, branch, expected in cases:
        got = compute_labels(rules, limit, files, branch)
        assert got == expected, (files, branch, got, expected)
    # Over the changed-files limit: file labels skipped, branch labels kept.
    many = ["kernel/src/net.rs", "kernel/src/mm.rs", "kernel/src/cpu.rs",
            "kernel/src/vfs.rs", "kernel/src/pci.rs", "kernel/src/ahci.rs",
            "kernel/src/nt.rs"]
    got = compute_labels(rules, limit, many, "rung/tcp-x")
    assert got == {"area: net"}, got  # branch .*tcp.* only
    # Size thresholds and ignores.
    assert size_label([("a.rs", 5, 5)])[0] == "size/XS"
    assert size_label([("a.rs", 60, 41)])[0] == "size/M"
    assert size_label([("Cargo.lock", 5000, 0), ("a.rs", 1, 0)])[0] == "size/XS"
    assert size_label([("vendor/x.c", 5000, 0), ("b.rs", 2000, 0)])[0] == "size/XL"
    assert size_label([("esp.img", 9999, 0)])[0] == "size/XS"
    print("self-test PASS")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        main()
