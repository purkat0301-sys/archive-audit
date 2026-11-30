> **That `.zip` from a stranger might write to `../../.ssh/authorized_keys`. A symlink might point at `/etc`, and the file after it lands there. How do you know before you extract?**
> archive-audit reads only the member list of a zip, tar or `.gz`/`.bz2`/`.xz` file and tells you which entries would escape the folder, plus links, special files, name collisions and size bombs. It never extracts. Zero dependencies.

<div align="center">

# archive-audit

**Look inside the archive before it touches your disk.**

[![CI](https://github.com/purkat0301-sys/archive-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/purkat0301-sys/archive-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

<img src="docs/audit.svg" alt="archive-audit on two example archives: traversal, absolute path, symlink outside, write through a link, setuid file" width="900">

<sub>Real output on the made-up archives in <a href="examples">examples/</a> (they hold one-line files; the audit never extracts). Made with <a href="https://github.com/purkat0301-sys/readme-shots">readme-shots</a>.</sub>

</div>

---

## Why

Path traversal in archives ("zip slip", "tar slip") is a long-running source of file-overwrite bugs in code that extracts uploads, downloads, packages and backups. Safe extraction needs the right library flags; knowing what is *in* an archive first is cheaper. archive-audit is a defensive pre-check for CI, upload handlers and the command line.

## Quick start

```bash
pip install git+https://github.com/purkat0301-sys/archive-audit

archive-audit download.zip backup.tar.gz     # exit 1 if any member is an error
archive-audit dump.sql.gz                    # warns if it unpacks to a bomb; nothing is written
archive-audit --fail-on warn upload.zip      # also fail on warnings
archive-audit --list-rules
```

```python
from archive_audit import audit

report = audit("upload.zip")
if report.errors():
    raise ValueError([f.line() for f in report.errors()])
```

## Rules

| code | level | meaning |
|---|---|---|
| AA001 | error | absolute path (`/x`, `C:\x`, `\\host\x`) |
| AA002 | error | path climbs out of the folder with `..` (resolved part by part, so `a/../b` is fine) |
| AA003 | error | symlink or hard link points outside the folder |
| AA004 | error | member is written through an earlier symlink |
| AA005 | error | device or FIFO in a tar |
| AA006 | warn | setuid / setgid or world-writable mode |
| AA007 | warn | same path twice (a later member replaces an earlier one) |
| AA008 | warn | names that differ only in letter case |
| AA009 | warn | control character in a name |
| AA010 | warn | size bomb: declared size, ratio per member, member count, or a gzip/bzip2/xz stream that unpacks too far (limits are options) |
| AA011 | info | Windows reserved name (`CON`, `NUL`, ...) or trailing dot / space |
| AA012 | warn | a file name ending in `..` |

Names are checked with both `/` and `\` as separators, so an archive that is harmless on Linux but not on Windows is still flagged.

## What was measured

[docs/EVAL.md](docs/EVAL.md) has the method, the first-run bugs and what is not covered.

<div align="center">
<img src="docs/eval.svg" alt="1500 tar archives extracted naively: 982 escaped, 982 flagged, 0 missed; 5645 member verdicts equal to tarfile.data_filter; 600 zip names against unzip" width="900">
</div>

- **tar, by behaviour:** 1500 random archives extracted with `tarfile` and no filter in a sandbox: 982 created something outside the folder, **all 982 were flagged, 0 missed**. 360 more were flagged for links and absolute names that did no damage by themselves.
- **tar, per member:** 5645 members judged by `tarfile.data_filter` and by archive-audit: **identical on all 5645** (after the first run found and fixed a bug with `..` inside a symlink's own name).
- **zip, against `unzip`:** `unzip` wrote outside the folder 0 times in 600 tests (it is a safe extractor), so the check is about names: we flagged 167 of the 207 names it had to rewrite; the other 40 are `d/../ok`-style names that resolve inside, which we treat as safe. We also flag names `unzip` accepts but Windows would not (absolute, drive letters, backslashes).
- **gzip / bzip2 / xz, against the command-line tools:** 600 random files (compressed tars and single files, some concatenated, some cut short). Unpacked size equal to `gzip -dc` / `bzip2 -dc` / `xz -dc` on all 545 readable files; the 55 damaged files are refused, as the tools refuse them; member lists equal to GNU `tar -t` on all 247 compressed tars; single-file names equal to `gzip -lN` on all 90 gzip files. The bomb flag matches the tools' byte counts against the limits on all 545. A 13 MB gzip of 3 GB of zeros is stopped at the 1 GiB default in about half a second on the machine used for these runs, using about 17 MB of memory.
- Not measured: other extractors (7-Zip, `bsdtar`, Windows, macOS), real-world archives, the bomb thresholds (my defaults), zip symlink members beyond unit tests. The evals are not run in CI; 52 tests are, on Python 3.10 to 3.13.

## Limits

- Reads headers only for zip and plain tar: a zip's declared sizes can lie, and nested archives are not opened. gzip, bzip2 and xz streams are decompressed in memory to count them, which costs CPU time up to `--max-size`.
- zip, tar, gzip, bzip2, xz (and their compressed tars). No 7z, rar or zstd.
- It tells you what is risky, not whether the sender is malicious.

## Compared with other options

Found by GitHub search on 2026-11-29, not run: tools that create zip-slip test archives, a vulnerable lab, a few small safe-extraction wrappers and a "tarslip guard" (0 stars each). archive-audit only reads and reports; it does not make exploit archives.

## Develop

```bash
python -m pip install -r requirements-dev.txt -e .
python -m pytest
```

Dependencies are pinned in `requirements-dev.txt`, and the workflow actions are pinned to commit SHAs. Plan: [ROADMAP.md](ROADMAP.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
