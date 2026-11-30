"""Read the member list of a zip or tar archive and report what would be unsafe to extract.

Nothing is extracted. Zip members are read from the central directory, tar members from their headers.
gzip, bzip2 and xz streams (single files or compressed tars) are decompressed in memory and counted.
"""
from __future__ import annotations

import os
import posixpath
import re
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field

from . import streams

RULES = {
    "AA001": ("error", "absolute path (starts with / or a drive letter or a UNC prefix)"),
    "AA002": ("error", "path climbs out of the extraction folder with .."),
    "AA003": ("error", "symlink or hard link points outside the extraction folder"),
    "AA004": ("error", "member is written through an earlier symlink"),
    "AA005": ("error", "special file (device, FIFO) in a tar"),
    "AA006": ("warn", "setuid / setgid bit or world-writable permissions"),
    "AA007": ("warn", "same path appears more than once (a later member replaces an earlier one)"),
    "AA008": ("warn", "names that differ only in letter case (collide on Windows and macOS)"),
    "AA009": ("warn", "control character in the name"),
    "AA010": ("warn", "very large, very compressible or very many members (size bomb)"),
    "AA011": ("info", "Windows reserved device name or trailing dot / space"),
    "AA012": ("warn", "file name ends in .. (it names a folder, extractors rewrite it)"),
}
_DRIVE = re.compile(r"^[A-Za-z]:")
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.I)


class ArchiveError(ValueError):
    """The file is not a readable zip or tar."""


@dataclass(frozen=True)
class Finding:
    code: str
    member: str
    detail: str = ""

    @property
    def level(self) -> str:
        return RULES[self.code][0]

    def line(self) -> str:
        d = f" ({self.detail})" if self.detail else ""
        return f"{self.level:<5} {self.code} {self.member!r}: {RULES[self.code][1]}{d}"


@dataclass(frozen=True)
class Limits:
    max_total: int = 1 << 30  # 1 GiB declared unpacked size
    max_ratio: int = 200  # per member, only above min_ratio_size
    min_ratio_size: int = 1 << 20
    max_members: int = 100_000


@dataclass
class Member:
    name: str
    kind: str  # file | dir | symlink | hardlink | special
    size: int = 0
    packed: int = 0
    mode: int = 0
    target: str = ""


@dataclass
class Report:
    kind: str
    members: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    unpacked: int | None = None  # bytes out of the compressed stream (gzip/bzip2/xz only)
    packed: int | None = None  # compressed file size (gzip/bzip2/xz only)
    capped: bool = False  # counting stopped at the size limit

    def errors(self):
        return [f for f in self.findings if f.level == "error"]


def _parts(name: str) -> list[str]:
    return [p for p in re.split(r"[\\/]+", name) if p not in ("", ".")]


def is_absolute(name: str) -> bool:
    return name.startswith(("/", "\\")) or bool(_DRIVE.match(name))


def climbs(name: str, base_depth: int = 0) -> bool:
    """True if resolving `..` component by component ever goes above the starting folder."""
    depth = base_depth
    for p in _parts(name):
        if p == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def _depth(parts: list[str]) -> int:
    """Folder depth after walking `parts`, counting each .. as one level up (may go negative)."""
    d = 0
    for p in parts:
        d += -1 if p == ".." else 1
    return d


def _link_escapes(m: Member) -> bool:
    t = m.target
    if not t:
        return False
    if is_absolute(t):
        return True
    if m.kind == "hardlink":  # tar hard links are relative to the archive root
        return climbs(t)
    # a symlink is resolved from the folder that holds it, which may itself contain ..
    return climbs(t, _depth(_parts(m.name)[:-1]))


def _zip_members(path) -> list[Member]:
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        raise ArchiveError(f"{path}: not a readable zip ({e})") from e
    out = []
    with zf:
        for i in zf.infolist():
            mode = (i.external_attr >> 16) & 0xFFFF if i.create_system == 3 else 0
            kind = "dir" if i.filename.endswith("/") else "file"
            target = ""
            if mode and stat.S_ISLNK(mode):
                kind = "symlink"
                if i.file_size <= 4096:
                    try:
                        target = zf.read(i).decode("utf-8", "replace")
                    except Exception:
                        target = ""
            elif mode and (stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode)):
                kind = "special"
            out.append(Member(i.filename, kind, i.file_size, i.compress_size, mode, target))
    return out


def _tar_members(path) -> list[Member]:
    try:
        tf = tarfile.open(path)
    except (tarfile.TarError, OSError, EOFError) as e:
        raise ArchiveError(f"{path}: not a readable tar ({e})") from e
    out = []
    with tf:
        try:
            for m in tf:
                kind = "dir" if m.isdir() else "symlink" if m.issym() else "hardlink" if m.islnk() else "file" if m.isreg() else "special"
                out.append(Member(m.name, kind, m.size, 0, m.mode, m.linkname if kind in ("symlink", "hardlink") else ""))
        except (tarfile.TarError, EOFError) as e:
            raise ArchiveError(f"{path}: damaged tar ({e})") from e
    return out


def members(path) -> tuple[str, list[Member]]:
    p = str(path)
    if zipfile.is_zipfile(p):
        return "zip", _zip_members(p)
    try:
        if tarfile.is_tarfile(p):
            return "tar", _tar_members(p)
    except OSError as e:
        raise ArchiveError(f"{p}: {e}") from e
    raise ArchiveError(f"{p}: neither a zip nor a tar archive")


def audit_members(kind: str, mem: list[Member], limits: Limits | None = None) -> Report:
    limits = limits or Limits()
    rep = Report(kind, mem)
    add = rep.findings.append
    seen: dict[str, str] = {}
    folded: dict[str, str] = {}
    links: dict[str, Member] = {}  # normalised path of each symlink so far
    total = 0
    for m in mem:
        n = m.name
        if is_absolute(n):
            add(Finding("AA001", n))
        if climbs(n):
            add(Finding("AA002", n))
        if m.kind != "dir" and _parts(n)[-1:] == [".."]:
            add(Finding("AA012", n))
        if m.kind in ("symlink", "hardlink") and _link_escapes(m):
            add(Finding("AA003", n, f"-> {m.target}"))
        norm = "/".join(_parts(n))
        if norm and not is_absolute(n):
            segs = _parts(n)
            for k in range(1, len(segs)):
                if "/".join(segs[:k]) in links:
                    add(Finding("AA004", n, f"through {'/'.join(segs[:k])}"))
                    break
        if m.kind == "symlink" and norm:
            links[norm] = m
        if m.kind == "special":
            add(Finding("AA005", n))
        if m.mode & 0o6000 or (m.mode & 0o002 and m.kind != "symlink"):
            add(Finding("AA006", n, oct(m.mode & 0o7777)))
        if m.kind != "dir" and norm:
            if norm in seen:
                add(Finding("AA007", n))
            seen[norm] = n
            fk = norm.casefold()
            if fk in folded and folded[fk] != norm:
                add(Finding("AA008", n, f"vs {folded[fk]}"))
            folded.setdefault(fk, norm)
        if any(ord(c) < 32 or ord(c) == 127 for c in n):
            add(Finding("AA009", n))
        if any(_RESERVED.match(p) or p != p.rstrip(". ") for p in _parts(n) if p not in ("..",)):
            add(Finding("AA011", n))
        total += m.size
        if m.packed and m.size >= limits.min_ratio_size and m.size / max(m.packed, 1) > limits.max_ratio:
            add(Finding("AA010", n, f"ratio {m.size // max(m.packed, 1)}:1"))
    if total > limits.max_total:
        add(Finding("AA010", "(archive)", f"{total} bytes declared"))
    if len(mem) > limits.max_members:
        add(Finding("AA010", "(archive)", f"{len(mem)} members"))
    return rep


def _compressed_tar(path, comp: str, limits: Limits) -> Report:
    """Members of a gzip/bzip2/xz tar, read from one pass over the decompressed stream."""
    out = []
    try:
        with streams._open(path, comp) as raw:
            c = streams.Counting(raw, limits.max_total)
            capped = False
            try:
                with tarfile.open(fileobj=c, mode="r|") as tf:
                    for m in tf:
                        kind = "dir" if m.isdir() else "symlink" if m.issym() else "hardlink" if m.islnk() else "file" if m.isreg() else "special"
                        out.append(Member(m.name, kind, m.size, 0, m.mode, m.linkname if kind in ("symlink", "hardlink") else ""))
                        if len(out) > limits.max_members:
                            break
                c.drain()  # end-of-archive blocks and anything after them still come out of the stream
            except streams.Capped:
                capped = True
    except streams.StreamError as e:
        raise ArchiveError(f"{path}: damaged {comp} stream ({e})") from e
    except (tarfile.TarError, EOFError) as e:
        raise ArchiveError(f"{path}: damaged tar inside {comp} ({e})") from e
    rep = audit_members(f"tar+{comp}", out, limits)
    _stream_findings(rep, path, c.count, capped, limits)
    return rep


def _stream_findings(rep: Report, path, unpacked: int, capped: bool, limits: Limits) -> None:
    packed = os.path.getsize(path)
    rep.unpacked, rep.packed, rep.capped = unpacked, packed, capped
    if capped:
        rep.findings.append(Finding("AA010", "(stream)", f"more than {limits.max_total} bytes after decompression; reading stopped there"))
    elif unpacked >= limits.min_ratio_size and unpacked / max(packed, 1) > limits.max_ratio:
        rep.findings.append(Finding("AA010", "(stream)", f"ratio {unpacked // max(packed, 1)}:1, {unpacked} bytes from {packed}"))


def _single(path, comp: str, limits: Limits) -> Report:
    """A gzip/bzip2/xz file that does not hold a tar: one member, named as gunzip -N / bunzip2 / unxz would."""
    stored = (streams.gzip_name(path) or "").rsplit("/", 1)[-1] if comp == "gzip" else ""  # gunzip -N keeps the last part only
    name = stored or streams.default_name(path, comp)
    try:
        unpacked, capped = streams.unpacked_size(path, comp, limits.max_total)
    except streams.StreamError as e:
        raise ArchiveError(f"{path}: damaged {comp} stream ({e})") from e
    rep = audit_members(comp, [Member(name, "file", unpacked, 0)], limits)
    rep.findings = [f for f in rep.findings if f.member != "(archive)"]  # the stream checks below cover size
    _stream_findings(rep, path, unpacked, capped, limits)
    return rep


def audit(path, limits: Limits | None = None) -> Report:
    limits = limits or Limits()
    p = str(path)
    if not zipfile.is_zipfile(p):
        try:
            comp = streams.compression(p)
        except OSError as e:
            raise ArchiveError(f"{p}: {e}") from e
        if comp:
            return _compressed_tar(p, comp, limits) if streams.is_tar(p, comp) else _single(p, comp, limits)
    kind, mem = members(path)
    return audit_members(kind, mem, limits)
