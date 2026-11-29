from archive_audit.cli import main
from test_core import make_tar, make_zip

import tarfile


def test_cli_exit_codes(tmp_path, capsys):
    ok = make_zip(tmp_path / "ok.zip", [("a.txt", b"x", None)])
    bad = make_zip(tmp_path / "bad.zip", [("../x", b"x", None)])
    warn = make_zip(tmp_path / "w.zip", [("a", b"1", None), ("A", b"2", None)])
    assert main([str(ok)]) == 0
    assert main([str(bad)]) == 1
    out = capsys.readouterr().out
    assert "AA002" in out and "'../x'" in out
    assert main([str(warn)]) == 0
    assert main([str(warn), "--fail-on", "warn"]) == 1
    (tmp_path / "junk").write_bytes(b"junk" * 300)
    assert main([str(tmp_path / "junk")]) == 2
    assert main([str(ok), str(bad)]) == 1


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    assert capsys.readouterr().out.count("AA0") == 12


def test_tar_through_cli(tmp_path, capsys):
    t = make_tar(tmp_path / "x.tar", [("s", tarfile.SYMTYPE, "/etc", 0o777)])
    assert main([str(t)]) == 1
    assert "AA003" in capsys.readouterr().out
