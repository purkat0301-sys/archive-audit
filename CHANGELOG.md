# Changelog

Dates are Asia/Shanghai.

## [0.1.0] - 2026-11-29
- `archive-audit FILE...` reads the member list of a zip or tar (nothing is extracted) and reports path traversal, absolute paths, links that point outside, writes through links, special files, setuid or world-writable modes, duplicate and case-colliding names, control characters, Windows reserved names and size bombs (rules AA001 to AA012).
- Exit code 1 on errors (or warnings with `--fail-on warn`), 2 for unreadable input; limits for size, ratio and member count are options.
- Measured against naive `tarfile` extraction, `tarfile.data_filter` and Info-ZIP `unzip` (docs/EVAL.md).
