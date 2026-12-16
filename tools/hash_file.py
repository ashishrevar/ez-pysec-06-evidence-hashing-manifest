#!/usr/bin/env python3
"""Directory hashing & integrity audit script for Lab 02: checks manifest.sha256 & detects duplicates."""
import hashlib
from collections import defaultdict
from pathlib import Path

samples = Path(__file__).parents[1] / "samples"
expected = {}
for line in (samples / "manifest.sha256").read_text(encoding="utf-8").splitlines():
    if line.strip():
        digest, rel = line.split(None, 1)
        expected[rel.strip()] = digest

by_hash = defaultdict(list)
for p in sorted((samples / "evidence_bag").rglob("*")):
    if not p.is_file():
        continue
    rel = f"evidence_bag/{p.name}"
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    by_hash[digest].append(p.name)
    status = "MATCH" if expected.get(rel) == digest else f"TAMPERED (expected {expected.get(rel, '')[:12]}..., got {digest[:12]}...)"
    print(f"{p.name:24s} {p.stat().st_size:4d} B  sha256[:12]={digest[:12]}  -> {status}")

dups = [names for names in by_hash.values() if len(names) > 1]
print("Duplicate byte-identical files:", dups)
