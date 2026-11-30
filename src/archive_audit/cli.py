"""Command line: archive-audit FILE..."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .core import RULES, ArchiveError, Limits, audit


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="archive-audit", description="Check a zip, tar, or gzip/bzip2/xz file for unsafe members before extracting it. Nothing is extracted.")
    p.add_argument("--version", action="version", version=f"archive-audit {__version__}")
    p.add_argument("files", nargs="*")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--max-size", type=int, default=Limits.max_total, help="declared unpacked bytes before AA010; also where counting a gzip/bzip2/xz stream stops (default 1 GiB)")
    p.add_argument("--max-ratio", type=int, default=Limits.max_ratio)
    p.add_argument("--max-members", type=int, default=Limits.max_members)
    p.add_argument("--fail-on", choices=["error", "warn", "info"], default="error")
    a = p.parse_args(argv)
    if a.list_rules:
        for code, (lvl, text) in RULES.items():
            print(f"{code}  {lvl:<5} {text}")
        return 0
    if not a.files:
        p.error("give at least one archive")
    order = {"info": 0, "warn": 1, "error": 2}
    limits = Limits(max_total=a.max_size, max_ratio=a.max_ratio, max_members=a.max_members)
    worst = 0
    for f in a.files:
        try:
            rep = audit(f, limits)
        except ArchiveError as e:
            print(f"error: {e}", file=sys.stderr)
            worst = max(worst, 2)
            continue
        size = ""
        if rep.unpacked is not None:
            size = f", {'more than ' if rep.capped else ''}{rep.unpacked - rep.capped} bytes unpacked from {rep.packed}"
        print(f"{f}: {rep.kind}, {len(rep.members)} member(s){size}, {len(rep.findings)} finding(s)")
        for fd in rep.findings:
            print(f"  {fd.line()}")
        if any(order[fd.level] >= order[a.fail_on] for fd in rep.findings):
            worst = max(worst, 1)
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
