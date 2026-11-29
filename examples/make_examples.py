"""Make the two example archives. They contain only made-up names and one-line files; nothing is dangerous to open
(the audit never extracts, and the names only matter to a careless extractor)."""
import io
import stat
import tarfile
import zipfile
from pathlib import Path

here = Path(__file__).parent
with zipfile.ZipFile(here / "suspicious.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for name in ["app/main.py", "../notes.txt", "C:\\temp\\x.txt", "Readme.txt", "README.TXT", "docs/CON.txt"]:
        zi = zipfile.ZipInfo(name, (2026, 11, 29, 0, 0, 0))
        zi.create_system = 3
        zi.external_attr = 0o100644 << 16
        z.writestr(zi, "example\n")
    zi = zipfile.ZipInfo("shortcut", (2026, 11, 29, 0, 0, 0))
    zi.create_system = 3
    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
    z.writestr(zi, "/etc")
with tarfile.open(here / "suspicious.tar", "w") as t:
    def add(name, typ=tarfile.REGTYPE, link="", mode=0o644, data=b"example\n"):
        ti = tarfile.TarInfo(name)
        ti.type, ti.linkname, ti.mode, ti.mtime = typ, link, mode, 1795000000
        ti.size = len(data) if typ == tarfile.REGTYPE else 0
        t.addfile(ti, io.BytesIO(data) if typ == tarfile.REGTYPE else None)
    add("project/README.md")
    add("../../outside.txt")
    add("/tmp/absolute.txt")
    add("data", tarfile.SYMTYPE, "../../shared")
    add("data/report.csv")
    add("tools/run.sh", mode=0o4755)
print("wrote", here)
