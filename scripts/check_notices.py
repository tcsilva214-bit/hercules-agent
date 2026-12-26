"""Prevent stale notices after a dependency or toolchain change."""
import hashlib
import re
from pathlib import Path

lock = Path("Cargo.lock").read_text()
sums = re.findall(r'^checksum = "([0-9a-f]{64})"$', lock, re.M)
digest = hashlib.sha256("".join(sorted(sums)).encode()).hexdigest()
rust = Path("RELEASE_RUSTC").read_text().strip()
lines = Path("THIRD_PARTY.txt").read_text(encoding="utf-8").splitlines()
if (not sums or "Dependency checksums SHA256 " + digest not in lines
        or "Rust toolchain " + rust not in lines):
    raise SystemExit("Regenerate THIRD_PARTY.txt with scripts/third_party.py and review the changes")
