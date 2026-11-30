import bz2
import gzip
import io
import lzma
import tarfile

import pytest

from archive_audit import ArchiveError, Limits, audit
from archive_audit.cli import main
from archive_audit.streams import default_name, gzip_name

COMPRESS = {"gzip": gzip.compress, "bzip2": bz2.compress, "xz": lzma.compress}
EXT = {"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz"}


def tar_bytes(entries):
    """entries: list of (name, data or None for a symlink to '../out')"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            if data is None:
                ti.type, ti.linkname = tarfile.SYMTYPE, "../out"
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def codes(rep):
    return sorted({f.code for f in rep.findings})


@pytest.mark.parametrize("comp", ["gzip", "bzip2", "xz"])
def test_compressed_tar_members_and_rules(tmp_path, comp):
    raw = tar_bytes([("ok.txt", b"hi"), ("../evil", b"x"), ("lnk", None)])
    p = tmp_path / f"a.tar{EXT[comp]}"
    p.write_bytes(COMPRESS[comp](raw))
    rep = audit(p)
    assert rep.kind == f"tar+{comp}"
    assert [m.name for m in rep.members] == ["ok.txt", "../evil", "lnk"]
    assert codes(rep) == ["AA002", "AA003"]
    assert rep.unpacked == len(raw) and rep.packed == p.stat().st_size and not rep.capped


@pytest.mark.parametrize("comp", ["gzip", "bzip2", "xz"])
def test_single_file_bomb_by_ratio(tmp_path, comp):
    p = tmp_path / f"zeros{EXT[comp]}"
    p.write_bytes(COMPRESS[comp](bytes(5 << 20)))
    rep = audit(p)
    assert rep.kind == comp
    assert [m.name for m in rep.members] == ["zeros"]
    assert rep.members[0].size == 5 << 20
    assert [(f.code, f.member) for f in rep.findings] == [("AA010", "(stream)")]
    assert "ratio" in rep.findings[0].detail


def test_counting_stops_at_the_limit(tmp_path):
    p = tmp_path / "big.gz"
    p.write_bytes(gzip.compress(bytes(3 << 20)))
    rep = audit(p, Limits(max_total=1 << 20))
    assert rep.capped and rep.unpacked == (1 << 20) + 1
    assert "reading stopped" in rep.findings[0].detail


def test_compressed_tar_bomb_stops_early(tmp_path):
    p = tmp_path / "b.tgz"
    p.write_bytes(gzip.compress(tar_bytes([("zeros", bytes(3 << 20))])))
    rep = audit(p, Limits(max_total=1 << 20))
    assert rep.capped
    assert ("AA010", "(stream)") in {(f.code, f.member) for f in rep.findings}


def test_small_or_incompressible_streams_are_quiet(tmp_path):
    p = tmp_path / "notes.txt.gz"
    p.write_bytes(gzip.compress(b"hello\n" * 1000))  # very compressible, but far under 1 MiB
    assert audit(p).findings == []


def test_gzip_stored_name(tmp_path):
    body = gzip.compress(b"data")
    p = tmp_path / "x.gz"
    p.write_bytes(bytes([0x1F, 0x8B, 8, 0x08]) + body[4:10] + b"../../etc/cron.d/job\0" + body[10:])
    assert gzip_name(p) == "../../etc/cron.d/job"
    rep = audit(p)
    assert rep.members[0].name == "job"  # what `gunzip -N` would write: GNU gzip drops the folders
    assert rep.findings == []
    p.write_bytes(bytes([0x1F, 0x8B, 8, 0x08]) + body[4:10] + b"dir/CON\0" + body[10:])
    assert codes(audit(p)) == ["AA011"]


def test_gzip_name_with_extra_field(tmp_path):
    body = gzip.compress(b"data")
    # rebuild the header with FEXTRA and FNAME set
    hdr = bytes([0x1F, 0x8B, 8, 0x04 | 0x08]) + body[4:10] + (3).to_bytes(2, "little") + b"abc" + b"name.txt\0"
    p = tmp_path / "e.gz"
    p.write_bytes(hdr + body[10:])
    assert gzip_name(p) == "name.txt"
    assert gzip.decompress(p.read_bytes()) == b"data"


@pytest.mark.parametrize("name, comp, want", [
    ("a.txt.gz", "gzip", "a.txt"), ("A.TGZ", "gzip", "A.tar"), ("x.tbz2", "bzip2", "x.tar"),
    ("d.xz", "xz", "d"), ("noext", "xz", "noext.out"), (".gz", "gzip", ".gz.out"),
])
def test_default_name(name, comp, want):
    assert default_name(name, comp) == want


def test_damaged_streams(tmp_path):
    p = tmp_path / "cut.gz"
    p.write_bytes(gzip.compress(bytes(100000))[:40])
    with pytest.raises(ArchiveError, match="damaged gzip"):
        audit(p)
    q = tmp_path / "cut.tar.xz"
    q.write_bytes(lzma.compress(tar_bytes([("a", b"x" * 5000)]))[:-30])
    with pytest.raises(ArchiveError, match="damaged"):
        audit(q)


def test_zero_block_is_a_plain_file(tmp_path):
    p = tmp_path / "z.bin.gz"
    p.write_bytes(gzip.compress(bytes(2048)))
    rep = audit(p)
    assert rep.kind == "gzip" and rep.members[0].name == "z.bin"


def test_member_limit_in_compressed_tar(tmp_path):
    p = tmp_path / "many.tgz"
    p.write_bytes(gzip.compress(tar_bytes([(f"f{i}", b"") for i in range(30)])))
    rep = audit(p, Limits(max_members=10))
    assert len(rep.members) == 11
    assert ("AA010", "(archive)") in {(f.code, f.member) for f in rep.findings}


def test_cli_line(tmp_path, capsys):
    p = tmp_path / "zeros.bz2"
    p.write_bytes(bz2.compress(bytes(2 << 20)))
    assert main([str(p)]) == 0  # AA010 is a warning
    out = capsys.readouterr().out
    assert f"bzip2, 1 member(s), {2 << 20} bytes unpacked from {p.stat().st_size}, 1 finding(s)" in out
    assert main([str(p), "--fail-on", "warn"]) == 1
    assert main([str(p), "--max-size", "1000"]) == 0
    assert "more than 1000 bytes unpacked" in capsys.readouterr().out
