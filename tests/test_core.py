import io
import stat
import tarfile
import zipfile

import pytest

from archive_audit import ArchiveError, Limits, audit
from archive_audit.core import Member, audit_members, climbs, is_absolute


def codes(rep):
    return sorted({f.code for f in rep.findings})


def make_zip(path, entries):
    """entries: list of (name, data|None, mode|None)"""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, mode in entries:
            zi = zipfile.ZipInfo(name)
            if mode is not None:
                zi.create_system = 3
                zi.external_attr = mode << 16
            z.writestr(zi, data if data is not None else b"x")
    return path


def make_tar(path, entries):
    """entries: list of (name, type, linkname, mode)"""
    with tarfile.open(path, "w") as t:
        for name, typ, link, mode in entries:
            ti = tarfile.TarInfo(name)
            ti.type = typ
            ti.linkname = link
            ti.mode = mode
            data = b"hi" if typ == tarfile.REGTYPE else None
            ti.size = 2 if data else 0
            t.addfile(ti, io.BytesIO(data) if data else None)
    return path


@pytest.mark.parametrize(
    "name,absolute,climb",
    [
        ("a/b.txt", False, False),
        ("./a/b", False, False),
        ("a//b", False, False),
        ("a/../b", False, False),
        ("../b", False, True),
        ("a/../../b", False, True),
        ("a/b/../../c", False, False),
        ("a/b/../../../c", False, True),
        ("/etc/passwd", True, False),
        ("C:\\x", True, False),
        ("c:/x", True, False),
        ("\\\\host\\share\\x", True, False),
        ("..\\x", False, True),
        ("a\\..\\..\\x", False, True),
        ("a..b/c", False, False),
        ("...", False, False),
    ],
)
def test_paths(name, absolute, climb):
    assert is_absolute(name) == absolute
    assert climbs(name) == climb


def test_clean_zip(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("src/", None, None), ("src/a.txt", b"hello", None), ("README", b"x", 0o100644)]))
    assert rep.kind == "zip" and rep.findings == []


def test_zip_traversal_and_absolute(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("../evil", None, None), ("/abs", None, None), ("ok", None, None)]))
    assert {(f.code, f.member) for f in rep.findings} == {("AA002", "../evil"), ("AA001", "/abs")}


def test_zip_symlink(tmp_path):
    lnk = stat.S_IFLNK | 0o777
    rep = audit(make_zip(tmp_path / "a.zip", [("l", b"/etc", lnk), ("m", b"../../x", lnk), ("n", b"sub/ok", lnk), ("d/o", b"../../x", lnk), ("d/p", b"../ok", lnk)]))
    bad = {f.member for f in rep.findings if f.code == "AA003"}
    assert bad == {"l", "m", "d/o"}


def test_write_through_symlink(tmp_path):
    lnk = stat.S_IFLNK | 0o777
    rep = audit(make_zip(tmp_path / "a.zip", [("etc", b"/etc", lnk), ("etc/passwd", b"x", None)]))
    assert ("AA004", "etc/passwd") in {(f.code, f.member) for f in rep.findings}


def test_tar_types(tmp_path):
    rep = audit(make_tar(tmp_path / "a.tar", [
        ("f", tarfile.REGTYPE, "", 0o644),
        ("s", tarfile.SYMTYPE, "../../x", 0o777),
        ("h", tarfile.LNKTYPE, "/etc/passwd", 0o644),
        ("h2", tarfile.LNKTYPE, "f", 0o644),
        ("dev", tarfile.CHRTYPE, "", 0o600),
        ("fifo", tarfile.FIFOTYPE, "", 0o600),
        ("suid", tarfile.REGTYPE, "", 0o4755),
        ("ww", tarfile.REGTYPE, "", 0o666),
    ]))
    got = {(f.code, f.member) for f in rep.findings}
    assert ("AA003", "s") in got and ("AA003", "h") in got and ("AA003", "h2") not in got
    assert ("AA005", "dev") in got and ("AA005", "fifo") in got
    assert ("AA006", "suid") in got and ("AA006", "ww") in got and ("AA006", "f") not in got


def test_tar_hardlink_is_relative_to_root(tmp_path):
    rep = audit(make_tar(tmp_path / "a.tar", [("d/h", tarfile.LNKTYPE, "d/target", 0o644), ("d/h2", tarfile.LNKTYPE, "../x", 0o644)]))
    assert [f.member for f in rep.findings if f.code == "AA003"] == ["d/h2"]


def test_duplicates_and_case(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("a.txt", b"1", None), ("./a.txt", b"2", None), ("B/x", b"1", None), ("b/x", b"2", None)]))
    assert codes(rep) == ["AA007", "AA008"]


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_duplicate_directories_are_fine(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("d/", None, None), ("d/", None, None)]))
    assert rep.findings == []


def test_control_and_reserved(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("a\x01b", None, None), ("dir/CON.txt", None, None), ("trail.", None, None), ("ok.txt", None, None)]))
    got = {(f.code, f.member) for f in rep.findings}
    assert ("AA009", "a\x01b") in got and ("AA011", "dir/CON.txt") in got and ("AA011", "trail.") in got
    assert not any(m == "ok.txt" for _, m in got)


def test_bomb_rules():
    big = [Member("a", "file", size=10 << 20, packed=1000)]
    assert codes(audit_members("zip", big)) == ["AA010"]
    assert codes(audit_members("zip", [Member("a", "file", size=900, packed=1)])) == []  # small: ratio ignored
    assert codes(audit_members("zip", [Member("a", "file", size=600, packed=500), Member("b", "file", size=600, packed=500)], Limits(max_total=1000))) == ["AA010"]
    assert codes(audit_members("tar", [Member(f"f{i}", "file") for i in range(5)], Limits(max_members=4))) == ["AA010"]


def test_not_an_archive(tmp_path):
    (tmp_path / "x.zip").write_bytes(b"hello world" * 100)
    with pytest.raises(ArchiveError):
        audit(tmp_path / "x.zip")
    with pytest.raises(ArchiveError):
        audit(tmp_path / "missing.tar")


def test_dotdot_file_name(tmp_path):
    rep = audit(make_zip(tmp_path / "a.zip", [("d/..", b"x", None), ("d/../ok", b"x", None)]))
    assert {(f.code, f.member) for f in rep.findings} == {("AA012", "d/..")}
