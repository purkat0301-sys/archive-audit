"""gzip, bzip2 and xz: single compressed files and compressed tars.

The stream is decompressed in memory, chunk by chunk, and only counted; nothing is written to disk
and the count stops one byte after the size limit, so a bomb costs at most that much work.
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tarfile
import zlib

CHUNK = 1 << 16
MAGIC = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\x00"}
SUFFIX = {"gzip": (".gz", ".tgz", ".z"), "bzip2": (".bz2", ".tbz2", ".tbz"), "xz": (".xz", ".txz")}
_TAR_SUFFIX = {".tgz": ".tar", ".tbz2": ".tar", ".tbz": ".tar", ".txz": ".tar"}
_ERRORS = (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError)


class Capped(Exception):
    """More bytes came out of the stream than the limit allows."""


class StreamError(ValueError):
    """The compressed stream is damaged."""


def compression(path) -> str | None:
    with open(path, "rb") as f:
        head = f.read(6)
    return next((k for k, m in MAGIC.items() if head.startswith(m)), None)


def _open(path, comp: str):
    return {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[comp](path, "rb")


class Counting:
    """File-like reader over a decompressor that counts bytes and raises Capped past `cap`."""

    def __init__(self, raw, cap: int):
        self.raw, self.cap, self.count = raw, cap, 0

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            parts = []
            while chunk := self.read(CHUNK):
                parts.append(chunk)
            return b"".join(parts)
        try:
            data = self.raw.read(min(n, self.cap + 1 - self.count) if self.count <= self.cap else 1)
        except _ERRORS as e:
            raise StreamError(str(e) or type(e).__name__) from e
        self.count += len(data)
        if self.count > self.cap:
            raise Capped
        return data

    def drain(self) -> None:
        while self.read(CHUNK):
            pass


def is_tar(path, comp: str) -> bool:
    """Does the decompressed stream start with a tar header?"""
    try:
        with _open(path, comp) as raw:
            block = raw.read(tarfile.BLOCKSIZE)
    except _ERRORS:
        return False
    if len(block) < tarfile.BLOCKSIZE:
        return False
    try:
        tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
    except tarfile.HeaderError:  # includes a zero block: an empty tar has nothing to list, so treat it as a plain file
        return False
    return True


def gzip_name(path) -> str | None:
    """The original file name stored in a gzip header (FNAME, used by `gunzip -N`), if any."""
    with open(path, "rb") as f:
        head = f.read(10)
        if len(head) < 10 or not head[3] & 0x08:
            return None
        if head[3] & 0x04:
            xlen = int.from_bytes(f.read(2), "little")
            f.read(xlen)
        name = bytearray()
        while (b := f.read(1)) and b != b"\0" and len(name) < 4096:
            name += b
    return name.decode("latin-1")


def default_name(path, comp: str) -> str:
    base = os.path.basename(str(path))
    low = base.lower()
    for s in SUFFIX[comp]:
        if low.endswith(s) and len(base) > len(s):
            return base[: -len(s)] + _TAR_SUFFIX.get(s, "")
    return base + ".out"


def unpacked_size(path, comp: str, cap: int) -> tuple[int, bool]:
    """(bytes counted, True if the count stopped at the cap)."""
    with _open(path, comp) as raw:
        c = Counting(raw, cap)
        try:
            c.drain()
        except Capped:
            return c.count, True
    return c.count, False
