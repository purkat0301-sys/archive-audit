# Changelog

Dates are Asia/Shanghai.

## [0.2.0] - 2026-11-30
- gzip, bzip2 and xz files are read directly. A compressed tar (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, ...) is listed in one pass; a single compressed file becomes one member, named as `gunzip -N` (stored gzip name, folders dropped) or `bunzip2` / `unxz` would name it.
- New stream bomb check (AA010 on `(stream)`): the stream is decompressed in memory and only counted, never written to disk. It is flagged when it unpacks to more than 200 times its size (from 1 MiB up), or past `--max-size`, where counting stops.
- The summary line shows the unpacked and packed bytes for these files. Damaged streams exit with 2.
- `eval/stream_eval.py`: 600 random files judged by GNU `gzip`, `bzip2`, `xz` and `tar`.

## [0.1.0] - 2026-11-29
- `archive-audit FILE...` reads the member list of a zip or tar (nothing is extracted) and reports path traversal, absolute paths, links that point outside, writes through links, special files, setuid or world-writable modes, duplicate and case-colliding names, control characters, Windows reserved names and size bombs (rules AA001 to AA012).
- Exit code 1 on errors (or warnings with `--fail-on warn`), 2 for unreadable input; limits for size, ratio and member count are options.
- Measured against naive `tarfile` extraction, `tarfile.data_filter` and Info-ZIP `unzip` (docs/EVAL.md).
