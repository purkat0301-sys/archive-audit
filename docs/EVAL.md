# How archive-audit was measured

Raw output: [eval-output.txt](eval-output.txt) and, for section 4, [eval-output-streams.txt](eval-output-streams.txt). Script: [eval/behavior_eval.py](../eval/behavior_eval.py). Everything runs inside temporary folders; it needs GNU `unzip` and Python 3.12+ (for `tarfile.data_filter`). It is not run in CI; the unit tests are.

Judges (none written by me):

| judge | question |
|---|---|
| `tarfile.extractall(filter="fully_trusted")` | what does a naive tar extractor actually create outside the extraction folder? |
| `tarfile.data_filter` (CPython's documented safe-extraction policy) | which members does it refuse? |
| Info-ZIP `unzip` 6 | where does a real zip extractor put a member with this name? |

## 1. tar, by behaviour (1500 random archives)

Each archive has 1 to 6 members drawn from plain names, `..` names, absolute names (pointing into the sandbox), symlinks and hard links with inside and outside targets, a symlink followed by a file written through it, and FIFOs. Extracted naively, **982 archives created something outside the folder** (or wrote through a link to outside); archive-audit flagged all 982 (**0 missed**). It flagged 1342 in total: the other 360 contain links that point outside, or absolute names, whose damage needs a second step, so this is policy rather than behaviour.

## 2. tar, member by member

5645 members, each judged by `tarfile.data_filter` (refuse: outside the folder, link outside, device) and by archive-audit (AA002, AA003, AA005): **5645 / 5645 the same verdict.** (`data_filter` strips a leading `/` instead of refusing it, so absolute names are left out of this comparison; archive-audit still flags them as AA001.)

## 3. zip, by what `unzip` does (600 archives with one name each)

Half are marked as made on FAT/DOS (where Info-ZIP reads a backslash as a separator), half as made on Unix. `unzip` is a safe extractor: **0 of 600 wrote outside the folder**. So the question is whether we flag the names it had to rewrite: it put 207 names somewhere other than their plain name; we flagged 167 of them. The other 40 are names like `d/../ok`, which stay inside the folder when resolved but which `unzip` rewrites to `d/ok` (it drops `..` parts). We do not flag them (they are safe by resolution; `data_filter` agrees). We flagged 203 that `unzip` left alone: 90 absolute names (`unzip` makes them relative), 78 drive-letter names such as `C:\x` (a literal file name on Linux, a path on Windows) and 35 names with backslashes in a Unix-made zip (literal on Linux, separators on Windows). Those are flagged on purpose: the archive is only safe on one platform.

## 4. gzip, bzip2 and xz, by the command-line tools (`eval/stream_eval.py`, added in 0.2.0)

Judges: GNU gzip 1.13, bzip2 1.0.8, XZ Utils 5.8.1 and GNU tar 1.35. 600 random files: half compressed tars (1-6 members, traversal and absolute names, symlinks, GNU and PAX formats), half single files (random bytes, zeros, repetitive text, empty; up to 6 MB), 15% with a second stream appended, 10% cut short, half of the single gzip files with a stored name (including `../../up.txt` and `dir/sub/n.bin`). The size limit is lowered to 5,000,000 bytes so that some files hit it.

| | result |
|---|---|
| unpacked bytes equal to `gzip -dc` / `bzip2 -dc` / `xz -dc` (or the limit + 1 when counting stopped) | 545 / 545 readable files |
| damaged files refused by both | 55 / 55 (one more is damaged only past the limit and is reported as too big, which is where counting stops) |
| member names equal to GNU `tar -tPf` | 247 / 247 compressed tars |
| single-file name equal to `gzip -lN` | 90 / 90 gzip files |
| `(stream)` AA010 exactly when the tool's byte count is past the limit, or at least 1 MiB and more than 200 times the file size | 545 / 545 (83 bombs) |

The bomb rule is applied to the tools' counts here, so this checks the counting and the rule, not whether 200:1 is the right threshold.

## What went wrong on the first runs

- First run, 300 tar archives: 8 member verdicts differed from `data_filter`; the ones I looked at were symlinks whose own name contains `..` (for example `d/../ok5 -> ../../esc1`). I had counted the folder depth from the number of name parts, ignoring the `..`. Fixed by resolving the name first.
- First zip comparison labelled "rewritten" by `unzip`'s warning text. `unzip` often rewrites silently, so the label was wrong; it now compares where the file actually landed.
- A file named `d/..` (it names a folder) was neither an escape nor flagged; `unzip` renames it. Added rule AA012.
- First stream run: 90 gzip names "differed" because `gzip -l` prints the folder of the file; the eval now compares the base name. While building it, a gzip of zeros was taken for an empty tar (a zero block is tar's end marker); such streams are now treated as plain files. Stored gzip names with folders were first flagged as traversal, but `gunzip -N` keeps only the last part, so archive-audit now does the same.
- The zip comparison is only about names. Symlink members in zips, tar members written through a link, and bombs are covered by unit tests, not by this evaluation.

## Not covered

- Other extractors (7-Zip, `bsdtar`, Windows Explorer, macOS Archive Utility, Java and Node libraries) may treat names differently.
- Whether a flagged archive is malicious; the tool lists risks, it does not decide intent.
- Size-bomb thresholds (they are defaults, chosen by me), zstd and other compressors, nested archives, encrypted zips, and zip64 or tar extensions beyond what Python reads.
- Real-world archives: only generated ones were used.
