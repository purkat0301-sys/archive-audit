"""Judge archive-audit by what real extractors do. Everything happens inside a temporary folder.

TAR  (a) naive extraction: tarfile.extractall(filter="fully_trusted") on random archives; "escaped" means
         something was created outside the extraction folder. A flagged archive that escaped is a catch,
         an escaped archive that was not flagged is a miss.
     (b) per member: tarfile's own data_filter (CPython's documented safe-extraction policy) against ours.
ZIP      Info-ZIP `unzip`: it is a safe extractor, so we ask whether it had to rewrite a name
         ("skipped ../ path component(s)", absolute paths) and compare with our AA001 / AA002.

usage: python eval/behavior_eval.py [N_TAR] [N_ZIP] [seed]
"""
from __future__ import annotations

import io
import os
import random
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from archive_audit import audit


def tree(p: Path):
    return {q for q in p.rglob("*")} if p.exists() else set()


def build_tar(rng, sb: Path, path: Path):
    """A random tar. Names that reach out stay inside the sandbox folder `sb` (three levels up at most)."""
    out = sb / "a" / "b" / "out"
    names = ["a.txt", "dir/b.txt", "./c.txt", "d/e/f.txt", "../x1", "../../x2", "../../../x3", "d/../../x4", "d/../ok5",
             str(sb / "abs1"), str(sb / "a" / "abs2")]
    link_targets = ["a.txt", "dir", "../../esc1", "../../../esc2", "../esc3", str(sb / "esc4"), "dir/b.txt", "."]
    members, used = [], set()
    for k in range(rng.randint(1, 6)):
        kind = rng.choices(["file", "dir", "sym", "hard", "fifo"], [50, 8, 20, 10, 4])[0]
        name = rng.choice(names)
        if name in used:
            name = f"u{k}/" + name.lstrip("./")
        used.add(name)
        if kind == "sym" and rng.random() < 0.4:  # a link followed by a member written through it
            link = f"lnk{k}"
            members.append((link, tarfile.SYMTYPE, rng.choice(link_targets)))
            members.append((f"{link}/pwn{k}", tarfile.REGTYPE, ""))
            continue
        typ = {"file": tarfile.REGTYPE, "dir": tarfile.DIRTYPE, "sym": tarfile.SYMTYPE, "hard": tarfile.LNKTYPE, "fifo": tarfile.FIFOTYPE}[kind]
        link = rng.choice(link_targets) if kind in ("sym", "hard") else ""
        if kind == "hard":
            link = rng.choice(["a.txt", "dir/b.txt", "../../esc1", str(sb / "esc4")])
        members.append((name, typ, link))
    with tarfile.open(path, "w") as t:
        for name, typ, link in members:
            ti = tarfile.TarInfo(name)
            ti.type, ti.linkname, ti.mode = typ, link, 0o644
            data = b"data" if typ == tarfile.REGTYPE else None
            ti.size = 4 if data else 0
            t.addfile(ti, io.BytesIO(data) if data else None)
    return out


def tar_eval(n, rng, tally, odd):
    for i in range(n):
        sb = Path(tempfile.mkdtemp())
        try:
            tp = sb / "t.tar"
            (sb / "a" / "b").mkdir(parents=True)
            out = build_tar(rng, sb, tp)
            out.mkdir()
            before = tree(sb)
            rep = audit(tp)
            flagged = any(f.code in ("AA001", "AA002", "AA003", "AA004") for f in rep.findings)
            try:
                with tarfile.open(tp) as t:
                    t.extractall(out, filter="fully_trusted")
            except Exception:
                pass
            created = tree(sb) - before - {tp}
            escaped = [c for c in created if out not in c.parents and c != out]
            # something written into out/ through a link that really lives elsewhere
            through = [c for c in created if out in c.parents and not c.is_symlink() and not str(c.resolve()).startswith(str(out.resolve()))]
            escaped = bool(escaped or through)
            tally["tar archives"] += 1
            tally["tar: escaped under naive extraction"] += escaped
            tally["tar: flagged (AA001-AA004)"] += flagged
            tally["tar: escaped and flagged (caught)"] += escaped and flagged
            tally["tar: escaped and NOT flagged (missed)"] += escaped and not flagged
            if escaped and not flagged:
                odd.append(("MISSED", [(m.name, m.kind, m.target) for m in rep.members]))
            # (b) per member against data_filter, with an empty destination so earlier members cannot interfere
            fresh = sb / "fresh" / "out"
            fresh.mkdir(parents=True)
            with tarfile.open(tp) as t:
                for m in t.getmembers():
                    try:
                        tarfile.data_filter(m, str(fresh))
                        theirs = False
                    except tarfile.FilterError:
                        theirs = True
                    mine = any(f.member == m.name and f.code in ("AA002", "AA003", "AA005") for f in rep.findings)
                    tally["member verdicts compared"] += 1
                    tally["member verdicts equal to tarfile.data_filter"] += mine == theirs
                    if mine != theirs and len(odd) < 6:
                        odd.append(("MEMBER", m.name, m.type, m.linkname, "ours" if mine else "theirs"))
        finally:
            shutil.rmtree(sb, ignore_errors=True)


ZIP_NAMES = ["a.txt", "dir/b.txt", "./c.txt", "d//e.txt", "../x1", "../../x2", "d/../ok", "d/../../x3", "/abs1", "//abs2",
             "..\\x4", "d\\..\\..\\x5", "C:\\x6", "c:/x7", "..", "d/..", ".../x8", "a\\b.txt", "\\abs3"]


def zip_eval(n, rng, tally, odd):
    for i in range(n):
        sb = Path(tempfile.mkdtemp())
        try:
            (sb / "a" / "b").mkdir(parents=True)
            out = sb / "a" / "b" / "out"
            out.mkdir()
            zp = sb / "t.zip"
            name = rng.choice(ZIP_NAMES)
            fat = rng.random() < 0.5  # a FAT/DOS archive: Info-ZIP reads backslash as a separator there
            with zipfile.ZipFile(zp, "w") as z:
                zi = zipfile.ZipInfo(name)
                zi.create_system = 0 if fat else 3
                z.writestr(zi, b"data")
            rep = audit(zp)
            mine = any(f.code in ("AA001", "AA002", "AA012") for f in rep.findings)
            r = subprocess.run(["unzip", "-o", "-q", str(zp), "-d", str(out)], capture_output=True, text=True)
            outside = [c for c in tree(sb) - {zp} if out not in c.parents and c != out and c not in (sb / "a", sb / "a" / "b")]
            landed = sorted(str(c.relative_to(out)) for c in out.rglob("*") if c.is_file())
            # where a plain extractor would put it: separators are / (and \ for FAT archives), "." and empty parts vanish
            sep = name.replace("\\", "/") if fat else name
            expected = ["/".join(p for p in sep.split("/") if p not in ("", "."))]
            rewrote = bool(outside) or landed != expected
            tally["zip archives (one name each)"] += 1
            tally["zip: unzip put it somewhere other than its plain name"] += rewrote
            tally["zip: unzip wrote OUTSIDE the folder"] += bool(outside)
            tally["zip: we flagged (AA001/AA002/AA012)"] += mine
            tally["zip: unzip rewrote it and we flagged it"] += rewrote and mine

            def why(nm):
                x = nm.replace("\\", "/")
                if x.startswith("/") or x.startswith("\\"):
                    return "absolute name (unzip makes it relative)"
                if len(x) > 1 and x[1] == ":":
                    return "drive-letter name (a Windows path; literal on Linux)"
                if "\\" in nm and not fat:
                    return "backslash name in a Unix-made zip (literal on Linux, a separator on Windows)"
                return "other"
            if rewrote and not mine:
                tally["zip: unzip rewrote it, we did NOT flag it - name with .. that stays inside (unzip drops the .. part)"] += 1
                if "d/../ok" not in name:
                    odd.append(("ZIP-UNFLAGGED", name, "FAT" if fat else "Unix", landed))
            if mine and not rewrote:
                tally["zip: we flagged it, unzip did not rewrite it - " + why(name)] += 1
                if why(name) == "other":
                    odd.append(("ZIP-OURS-ONLY", name, "FAT" if fat else "Unix", landed))
        finally:
            shutil.rmtree(sb, ignore_errors=True)


def main():
    n_tar = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
    n_zip = int(sys.argv[2]) if len(sys.argv) > 2 else 600
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 20261129
    rng = random.Random(seed)
    tally: Counter = Counter()
    odd: list = []
    tar_eval(n_tar, rng, tally, odd)
    zip_eval(n_zip, rng, tally, odd)
    print(f"seed {seed}")
    for k in sorted(tally):
        print(f"  {tally[k]:>5}  {k}")
    for o in odd[:12]:
        print("  e.g.", o)


if __name__ == "__main__":
    main()
