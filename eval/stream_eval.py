"""Judge the gzip / bzip2 / xz support by the command-line tools. Everything happens in a temporary folder.

For N random files (compressed tars and single compressed files; some concatenated, some cut short):
  size     bytes counted by archive-audit  vs  `gzip -dc` / `bzip2 -dc` / `xz -dc` piped into a counter
  damaged  archive-audit refuses the file  vs  the tool exits non-zero (unless the damage lies past the size limit)
  members  member names of a compressed tar  vs  GNU `tar -tPf` (which runs the same tools)
  name     the single-file name for gzip  vs  `gzip -lN` (the name `gunzip -N` would write)
  bomb     AA010 "(stream)"  vs  the tool's byte count against the documented limits (1 MiB, 200:1, cap)

usage: python eval/stream_eval.py [N] [seed]
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import random
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from archive_audit import ArchiveError, Limits, audit

TOOL = {"gzip": "gzip", "bzip2": "bzip2", "xz": "xz"}
COMPRESS = {"gzip": gzip.compress, "bzip2": bz2.compress, "xz": lzma.compress}
EXT = {"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz"}
NAMES = ["a.txt", "dir/b.txt", "./c.txt", "../x1", "../../x2", "d/../../x3", "/abs", "con.txt", "e f/g.bin", "deep/" * 6 + "h"]


def payload(rng) -> bytes:
    kind = rng.choice(["random", "zeros", "text", "empty"])
    n = rng.choice([0, 10, 3000, 200_000, 1_500_000, 6_000_000])
    if kind == "random":
        return rng.randbytes(min(n, 300_000))
    if kind == "zeros":
        return bytes(n)
    if kind == "text":
        return b"".join(b"log line %d ok\n" % (i % 97) for i in range(n // 14))
    return b""


def tar_bytes(rng) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=rng.choice([tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])) as t:
        for k in range(rng.randint(1, 6)):
            name = rng.choice(NAMES)
            ti = tarfile.TarInfo(name)
            if rng.random() < 0.2:
                ti.type, ti.linkname = tarfile.SYMTYPE, rng.choice(["a.txt", "../out", "/etc"])
                t.addfile(ti)
            else:
                data = payload(rng) if rng.random() < 0.3 else rng.randbytes(rng.randint(0, 2000))
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build(rng, folder: Path, i: int):
    comp = rng.choice(list(COMPRESS))
    is_tar = rng.random() < 0.5
    raw = tar_bytes(rng) if is_tar else payload(rng)
    data = COMPRESS[comp](raw)
    if rng.random() < 0.15:  # concatenated streams: all three tools read on
        data += COMPRESS[comp](raw[: len(raw) // 2])
    stored = None
    if comp == "gzip" and not is_tar and rng.random() < 0.5:
        stored = rng.choice(["orig.txt", "../../up.txt", "dir/sub/n.bin", "con", "plain"])
        data = bytes([0x1F, 0x8B, 8, 0x08]) + data[4:10] + stored.encode() + b"\0" + data[10:]
    if rng.random() < 0.1:
        data = data[: max(len(data) // 2, 12)]  # cut short
    name = f"f{i:04d}" + (".tar" if is_tar else ".bin") + EXT[comp]
    p = folder / name
    p.write_bytes(data)
    return p, comp


def tool_count(p: Path, comp: str) -> tuple[int, bool]:
    proc = subprocess.Popen([TOOL[comp], "-dc", str(p)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    n = 0
    while chunk := proc.stdout.read(1 << 16):
        n += len(chunk)
    return n, proc.wait() == 0


def tar_names(p: Path) -> list[str] | None:
    r = subprocess.run(["tar", "-tPf", str(p)], capture_output=True)
    if r.returncode != 0:
        return None
    return [ln.rstrip("/") for ln in r.stdout.decode("utf-8", "surrogateescape").splitlines()]


def gzip_listed_name(p: Path) -> str | None:
    r = subprocess.run(["gzip", "-lN", str(p)], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return os.path.basename(r.stdout.splitlines()[1].split(None, 3)[3])  # gzip -l prefixes the folder


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    limits = Limits(max_total=5_000_000)  # small cap so some files hit it
    c = Counter()
    bad = []
    with tempfile.TemporaryDirectory() as td:
        for i in range(n):
            p, comp = build(rng, Path(td), i)
            truth, ok = tool_count(p, comp)
            try:
                rep = audit(p, limits)
            except ArchiveError:
                rep = None
            c["files", comp] += 1
            # archive-audit stops counting one byte past the limit, so a file damaged further on is
            # (correctly) reported as too big rather than as damaged
            if not ok and not (rep is not None and rep.capped and truth > limits.max_total):
                c["damaged agree" if rep is None else "damaged differ"] += 1
                if rep is not None:
                    bad.append(f"{p.name}: the tool failed after {truth} bytes, archive-audit read it")
                continue
            if rep is None:
                c["damaged differ"] += 1
                bad.append(f"{p.name}: the tool read {truth} bytes, archive-audit refused it")
                continue
            c["readable" if ok else "damaged after the limit"] += 1
            want = min(truth, limits.max_total + 1)
            c["size agree" if rep.unpacked == want else "size differ"] += 1
            if rep.unpacked != want:
                bad.append(f"{p.name}: tool {truth} bytes, archive-audit {rep.unpacked}")
            capped = truth > limits.max_total
            ratio = truth >= limits.min_ratio_size and truth / max(p.stat().st_size, 1) > limits.max_ratio
            flagged = any(f.code == "AA010" and f.member == "(stream)" for f in rep.findings)
            c["bomb", capped or ratio] += 1
            c["bomb agree" if flagged == (capped or ratio) else "bomb differ"] += 1
            if flagged != (capped or ratio):
                bad.append(f"{p.name}: tool count {truth}, expected AA010={capped or ratio}, got {flagged}")
            if rep.kind.startswith("tar+"):
                if not rep.capped:
                    names = tar_names(p)
                    ours = [m.name for m in rep.members]
                    c["tar names agree" if names == ours else "tar names differ"] += 1
                    if names != ours:
                        bad.append(f"{p.name}: tar -t {names}, archive-audit {ours}")
            elif comp == "gzip":
                expect = gzip_listed_name(p)
                ours = rep.members[0].name
                if expect is not None:
                    c["gzip name agree" if ours == expect else "gzip name differ"] += 1
                    if ours != expect:
                        bad.append(f"{p.name}: gzip -lN {expect!r}, archive-audit {ours!r}")
    for k, v in sorted(c.items(), key=str):
        print(f"{k}: {v}")
    for b in bad[:25]:
        print("  " + b)
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
