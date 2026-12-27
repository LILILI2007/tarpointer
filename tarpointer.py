"""Find Git LFS pointer files in a release tarball without extracting it."""
import argparse
import contextlib
import gzip
import json
import re
import sys
import tarfile
import zlib


POINTER = re.compile(
    rb"version https://(?:git-lfs|hawser)\.github\.com/spec/v1\n"
    rb"(?:ext-[0-9]+-[a-z0-9.-]+ [^\r\n]+\n)*"
    rb"oid sha256:([a-f0-9]{64})\nsize ([0-9]{1,19})\n?"
)


class StrictInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        # tarfile normally treats a malformed second header as end of input.
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError as exc:
            raise tarfile.ReadError("Missing end marker or corrupt TAR header") from exc


class Prefixed:
    """Replay two detection bytes even on pipes that return short peeks."""
    def __init__(self, prefix, raw):
        self.prefix = prefix
        self.raw = raw

    def read(self, size=-1):
        count = len(self.prefix) if size < 0 else min(size, len(self.prefix))
        chunk, self.prefix = self.prefix[:count], self.prefix[count:]
        return chunk + self.raw.read(-1 if size < 0 else size - count)


class Limited:
    def __init__(self, raw, maximum):
        self.raw = raw
        self.remaining = maximum

    def read(self, size):
        data = self.raw.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("Uncompressed TAR exceeds --max-mib")
        return data


def scan(raw, allow=(), max_mib=4096, max_entries=200000):
    """Read one TAR or gzip TAR from a buffered binary stream."""
    found = []
    regular = entries = 0
    allowed = set(allow)
    header = raw.read(2)
    raw = Prefixed(header, raw)
    with contextlib.ExitStack() as stack:
        if header == b"\x1f\x8b":
            raw = stack.enter_context(gzip.GzipFile(fileobj=raw))
        stream = Limited(raw, max_mib * 1024 * 1024)
        archive = stack.enter_context(tarfile.open(
            fileobj=stream, mode="r|", tarinfo=StrictInfo, bufsize=65536))
        for item in archive:
            entries += 1
            if entries > max_entries:
                raise ValueError("Too many TAR entries")
            if item.size < 0:
                raise ValueError("Negative entry size")
            if not item.isfile():
                continue
            regular += 1
            if not 0 < item.size < 1024:
                continue
            with archive.extractfile(item) as member:
                data = member.read()
            match = POINTER.fullmatch(data.replace(b"\r\n", b"\n"))
            if match:
                found.append(dict(path=item.name, entry=entries,
                                  oid=match[1].decode("ascii"),
                                  expected_bytes=int(match[2]),
                                  allowed=item.name in allowed))
        # Require both zero blocks and consume the trailer to validate gzip CRC.
        if archive.fileobj.read(512) != bytes(512):
            raise ValueError("Missing second TAR end marker")
        while True:
            block = archive.fileobj.read(65536)
            if not block:
                break
            if block.strip(b"\0"):
                raise ValueError("Unexpected content after TAR end markers")
    issues = [p for p in found if not p["allowed"]]
    return dict(entries=entries, regular_files=regular, pointers=found,
                unexpected=len(issues), expected_bytes=sum(p["expected_bytes"] for p in issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", help="TAR or gzip TAR path, or - for binary stdin")
    parser.add_argument("--allow", action="append", default=[], metavar="PATH",
                        help="exact archive path of an intentional pointer (repeatable)")
    parser.add_argument("--max-mib", type=int, default=4096,
                        help="uncompressed TAR limit in MiB (default 4096)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.max_mib <= 0:
        parser.error("--max-mib must be positive")
    try:
        with contextlib.ExitStack() as stack:
            raw = sys.stdin.buffer if args.archive == "-" else stack.enter_context(
                open(args.archive, "rb"))
            report = scan(raw, args.allow, args.max_mib)
    except (OSError, tarfile.TarError, ValueError, EOFError, zlib.error,
            OverflowError, RecursionError) as exc:
        print("Cannot complete scan:", ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["pointers"]:
            status = "allowed" if row["allowed"] else "pointer"
            print(status, ascii(row["path"]), row["expected_bytes"], "bytes")
        print(f"{report['regular_files']} regular files, {report['unexpected']} unexpected "
              f"pointers ({report['expected_bytes']} declared bytes)")
    return int(bool(report["unexpected"]))


if __name__ == "__main__":
    sys.exit(main())
