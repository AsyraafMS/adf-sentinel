#!/usr/bin/env python3
"""Similarity check between ADF Sentinel and another Python codebase (e.g. commandctrl/adf).

Read-only evidence for ``docs/credit-and-similarity.md``. Compares Python sources with
line-level and sequence-level metrics; it does not modify anything.

    python3 tools/similarity_check.py --ours adf_sentinel --theirs /path/to/adf
"""
from __future__ import annotations

import argparse
import difflib
import pathlib
import re


def py_files(root: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in str(p))


def normalised(p: pathlib.Path) -> list[str]:
    """Non-empty, non-comment lines with whitespace collapsed (code shape, not prose)."""
    out: list[str] = []
    for line in p.read_text(errors="ignore").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(re.sub(r"\s+", " ", s))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ours", default="adf_sentinel")
    ap.add_argument("--theirs", required=True)
    ap.add_argument("--min-line", type=int, default=20, help="ignore shorter lines")
    args = ap.parse_args()

    ours_root, theirs_root = pathlib.Path(args.ours), pathlib.Path(args.theirs)
    ours = {p.relative_to(ours_root).as_posix(): normalised(p) for p in py_files(ours_root)}
    theirs = {p.relative_to(theirs_root).as_posix(): normalised(p) for p in py_files(theirs_root)}

    ours_lines = {l for ls in ours.values() for l in ls if len(l) >= args.min_line}
    theirs_lines = {l for ls in theirs.values() for l in ls if len(l) >= args.min_line}
    shared = ours_lines & theirs_lines

    print(f"ours:   {sum(len(v) for v in ours.values())} normalised lines in {len(ours)} files")
    print(f"theirs: {sum(len(v) for v in theirs.values())} normalised lines in {len(theirs)} files")
    print(f"shared substantive lines (>= {args.min_line} chars): {len(shared)} "
          f"({len(shared) / max(1, len(ours_lines)) * 100:.2f}% of ours)")
    for line in sorted(shared)[:30]:
        print(f"  shared: {line[:140]}")

    print("\ntop file pairs by difflib.SequenceMatcher ratio (normalised text):")
    pairs = []
    for name, ls in ours.items():
        a = "\n".join(ls)
        for tname, tls in theirs.items():
            b = "\n".join(tls)
            if difflib.SequenceMatcher(None, a, b).quick_ratio() <= 0.55:
                continue
            pairs.append((difflib.SequenceMatcher(None, a, b).ratio(), name, tname))
    for ratio, a, b in sorted(pairs, reverse=True)[:10]:
        print(f"  {ratio:.3f}  {a}  <->  {b}")
    if not pairs:
        print("  (none above 0.55)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
