# Tarpointer

Catch Git LFS placeholders in release archives before shipping them.
Run this on the **finished artifact** after packing an npm package, Python
sdist or source release. A clean Git checkout alone cannot tell you which
bytes the packaging job actually used.

Tarpointer scans a single uncompressed TAR or gzip TAR (.tar.gz, .tgz)
sequentially or a ZIP file by path. No extraction, network, repository, LFS server or manifest
is needed.

## Install and run

Download the source ZIP from Releases, extract it and copy tarpointer.py
to your tools directory. Use Python 3.9+ with the standard library.

```sh
python tarpointer.py project.tar.gz
python tarpointer.py package.tgz --json
python tarpointer.py source.tar --allow fixtures/intentional-pointer.txt
python tarpointer.py --zip source.zip --json
```

For a binary-safe shell such as Bash, scan standard input with
`python tarpointer.py - < package.tgz`. On Windows pass a file path directly.

For GitHub source downloads, scan the actual downloaded ZIP. If a pointer
is unexpected, verify the build has the asset contents and repack them.
See [GitHub archive settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/managing-git-lfs-objects-in-archives-of-your-repository)
for how including LFS objects affects bandwidth usage.

ZIP mode requires a seekable file path. It reads each entry by position
in the central directory, including duplicate names. An exact allowance
applies to every occurrence. Python's zipfile reads each member to EOF
for CRC checking. Only unencrypted stored and deflated members are
supported. ZIP limits apply to total declared uncompressed member sizes
and entry count after reading the central directory. This is a pointer
check for trusted artifacts, not a ZIP structure or extraction safety audit.

Try a self-contained example in the extracted source directory:

```sh
python -c "from test_tarpointer import pack, POINTER; from pathlib import Path; Path('example.tar').write_bytes(pack(('data/model.bin', POINTER)))"
python tarpointer.py example.tar
```

Expected output (exit 1):

```text
pointer 'data/model.bin' 32768 bytes
1 regular files, 1 unexpected pointers (32768 declared bytes)
```

Check that the packaging workspace has the authorized LFS content, rebuild
from that workspace and scan again. For a fixture intentionally containing
pointer text, use `--allow data/model.bin`. Each repeated --allow matches
one exact, case-sensitive archive name including any directory prefix.
It covers every occurrence of that name. Allowed entries stay in JSON.

## CI

```sh
set -eu
artifact=$(npm pack --ignore-scripts --silent)
python tools/tarpointer.py "$artifact" --json > lfs-report.json
```

Use your regular build before packing. If it relies on npm lifecycle scripts,
scan the artifact produced by your existing workflow instead.

| Exit | Meaning |
| --- | --- |
| 0 | Scan completed without unexpected pointers |
| 1 | Review one or more unexpected pointers |
| 2 | Invalid input, incomplete scan or limit exceeded. Discard any prior report. |

JSON includes entries, regular_files, pointers, unexpected and expected_bytes.
Each pointer records its path, one-based entry number, SHA-256 object ID,
declared byte count and allowance. The top-level byte sum counts unexpected
occurrences, including duplicates. It does not estimate download size.

## Scope

- Recognizes whole regular files under 1024 bytes with the common Git LFS
  v1 or historical Hawser header, optional ext lines, lowercase SHA-256 IDs
  and decimal sizes. Accepts CRLF or missing final newline. Documentation
  consisting entirely of a pointer will also match.
- Skips hard links, symlinks and special entries. No recursion into packed
  members. Cannot detect absent files, other placeholder formats, or verify
  that payload bytes match a Git revision.
- Requires two TAR end blocks, zero padding only and a valid gzip trailer
  when compressed. xz and bzip2 are outside scope.
- Defaults to 4096 MiB of decompressed input (adjust with --max-mib)
  and 200,000 entries. Metadata and findings consume memory. Use trusted
  build artifacts or isolate the process with resource limits.

Run `python -m unittest -v` in the source directory. One integration test
uses Git LFS when installed. Tested on Windows with Python 3.9.13, Git LFS
3.7.1 and npm 11.16.0. MIT license.
