#!/usr/bin/env bash
# Enforce the known-defect quarantine ratchet.
#
# Defect tests are marked with `#[ignore = "DEFECT …"]` until the underlying
# bug is fixed.  The baseline in .github/known-defects.txt records every
# quarantined test that is allowed to exist.
#
#   * A defect test not present in the baseline fails the build: new defects
#     must not be silently quarantined.
#   * A baseline entry that no longer exists fails the build: fixing a defect
#     requires deleting its baseline entry, so the ratchet only turns one way.
#
# The baseline is currently empty — every quarantined defect has been fixed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
baseline="${repo_root}/.github/known-defects.txt"

cd "${repo_root}"

python3 - "${baseline}" <<'PY'
import re
import sys
from pathlib import Path

baseline_path = Path(sys.argv[1])
root = Path("crates")

# `#[ignore = "DEFECT …"]` is the quarantine marker.  Allow the attribute to
# span lines (the reason string is often wrapped with trailing backslashes).
ignore_attr = re.compile(r"#\[ignore\s*=\s*\"DEFECT.*?\"\]", re.S)
fn_name = re.compile(r"\bfn\s+([A-Za-z0-9_]+)")

found = set()
for source in sorted(root.rglob("*.rs")):
    text = source.read_text(encoding="utf-8")
    for attr in ignore_attr.finditer(text):
        match = fn_name.search(text, attr.end())
        if match:
            found.add(f"{source.as_posix()}::{match.group(1)}")

baseline = set()
for raw in baseline_path.read_text(encoding="utf-8").splitlines():
    line = raw.split("#", 1)[0].strip()
    if line:
        baseline.add(line)

new = sorted(found - baseline)
stale = sorted(baseline - found)

if new:
    print("New quarantined defect tests are not allowed:", file=sys.stderr)
    for entry in new:
        print(f"  + {entry}", file=sys.stderr)

if stale:
    print("Baseline lists defects that are no longer quarantined —", file=sys.stderr)
    print("remove these entries from .github/known-defects.txt:", file=sys.stderr)
    for entry in stale:
        print(f"  - {entry}", file=sys.stderr)

if new or stale:
    sys.exit(1)

print(f"known-defect ratchet OK ({len(found)} quarantined defect test(s))")
PY
