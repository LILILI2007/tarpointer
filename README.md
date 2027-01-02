# Tarpointer

Catch Git LFS placeholders in release archives before shipping them.
Run this on the **finished artifact** after packing an npm package, Python
sdist or source release. A clean Git checkout alone cannot tell you which
bytes the packaging job actually used.

Tarpointer scans a single uncompressed TAR or gzip TAR (.tar.gz, .tgz)
sequentially, a ZIP file by path, or a staged directory. No extraction,
network, repository, LFS server or manifest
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

## Require assets that must ship

A package can contain no pointers because the build omitted the data
entirely. Check each critical path in the finished package. For example,
if npm should include a model and vocabulary, run

~~~sh
python tarpointer.py package.tgz --require-asset package/data/model.bin --require-asset package/data/vocab.txt --json
~~~

Use exact, case-sensitive names with the archive prefix. For a directory,
use slash-separated paths relative to its root. With --tar-member, name
files inside the selected TAR. Each required path must occur exactly once
as a nonempty regular file without a recognized pointer. This requirement
still applies to allowed pointers. Repeating an identical requirement has
no effect. This checks presence and basic file type only. A truncated or
incorrect nonempty payload can pass.

When requirements are supplied, JSON adds asset_failures with a path
and reason for each failure (missing, duplicate, nonregular, empty or
pointer). Duplicate takes precedence. The unexpected and expected_bytes
fields still describe pointers only. An empty asset_failures array means
all required assets passed. Directory scan errors still exit 2.

## Check a package inside a CI artifact ZIP

If the ZIP wraps a packed npm package or Python source distribution,
select the exact member to stream without extracting either archive.

~~~sh
python tarpointer.py build.zip --tar-member dist/app-1.0.0.tgz --json
python tarpointer.py build.zip --tar-member dist/app-1.0.0.tgz --allow package/test/example.bin
~~~

This mode scans only the named TAR or gzip TAR. It skips siblings.
The member name is case-sensitive and must occur exactly once as a
regular, unencrypted stored or deflated member. A missing, duplicate
or unreadable selection gives exit 2. JSON adds tar_member. Counts,
pointer paths and --allow refer to the inner TAR. Run separately for
each package. Use --zip separately to check the outer level.

The entry cap applies independently to the ZIP directory and inner TAR.
The MiB limit applies independently to the selected member after ZIP
decompression and to its TAR stream after any gzip decompression.
Use trusted artifacts. The ZIP directory is loaded before checking limits.

## Check a staging directory before packaging

When a build copies model files or media without Git metadata, check the
actual directory that will ship. Keep the report outside the input tree.

```sh
python tarpointer.py --directory dist --json > lfs-report.json
python tarpointer.py --directory dist --allow examples/sample.bin
```

Paths are relative to the chosen directory, with forward slashes.
The scan visits children in name order, descending into each folder
before moving to its next sibling. Entry numbers count files and
subdirectories, excluding the root. Hidden names (including .git)
are included. Each hard-linked filename counts separately.

Use a trusted, stable staging tree. A symlink, Windows reparse point,
special file or unreadable directory causes exit 2. This includes a
linked root. The check does not protect against concurrent replacements.
Only regular files of 1 to 1023 bytes are opened. In directory mode
`--max-mib` limits the sum of these candidate sizes, so large assets
do not consume the read budget. The 200,000 entry limit still applies.
Checking a staging tree cannot detect changes made later by a packager.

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
| 0 | Scan completed without unexpected pointers or failed asset requirements |
| 1 | Review unexpected pointers or failed asset requirements |
| 2 | Invalid input, incomplete scan or limit exceeded. Discard any prior report. |

JSON includes entries, regular_files, pointers, unexpected and expected_bytes.
Each pointer records its path, one-based entry number, SHA-256 object ID,
declared byte count and allowance. The top-level byte sum counts unexpected
occurrences, including duplicates. It does not estimate download size.

## Scope

- Recognizes whole regular files under 1024 bytes with the common Git LFS
  v1 or historical Hawser or Git Media header, lowercase SHA-256 IDs
  and nonnegative decimal sizes up to 2^63 − 1. Accepts CRLF, ASCII
  whitespace around the file, a leading plus on sizes or missing final
  newline. Optional extension lines need distinct single-digit priorities,
  ASCII names (letters, digits, underscore, then also dots or hyphens)
  and SHA-256 IDs. This checks for placeholders, not canonical encoding.
  Documentation
  consisting entirely of a pointer will also match.
- Archive mode skips link and special entries. Except for --tar-member, no recursion into packed
  members. Cannot detect unspecified missing files, other placeholder formats, or verify
  that payload bytes match a Git revision.
- Requires two TAR end blocks, zero padding only and a valid gzip trailer
  when compressed. xz and bzip2 are outside scope.
- Defaults to 4096 MiB of decompressed input (adjust with --max-mib)
  and 200,000 entries. Metadata and findings consume memory. Use trusted
  build artifacts or isolate the process with resource limits.

Run `python -m unittest -v` in the source directory. One integration test
uses Git LFS when installed. Tested on Windows with Python 3.9.13, Git LFS
3.7.1 and npm 11.16.0. MIT license.
