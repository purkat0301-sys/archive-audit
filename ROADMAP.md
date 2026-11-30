# Roadmap

One meaningful update per week. Nothing is promised until it is in the CHANGELOG.

- **Week 1 (0.1.0):** zip and tar audit; measured against naive extraction, `data_filter` and `unzip`.
- **Week 2 (0.2.0):** gzip/bzip2/xz single-file streams and `.tar.gz` bomb checks without unpacking to disk, measured against GNU gzip, bzip2, xz and tar.
- **Week 3:** 7z and rar member lists where the format allows it without a dependency.
- **Week 4:** a `--json` report and a pre-commit hook for repositories that vendor archives.
