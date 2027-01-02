"""Find Git LFS pointers in staged directories or release archives."""
import argparse
import contextlib
import gzip
import json
from pathlib import Path
import re
import stat
import sys
import tarfile
import zlib
import zipfile


POINTER = re.compile(
    rb"version (?:https://(?:git-lfs|hawser)\.github\.com/spec/v1|http://git-media\.io/v/2)\n"
    rb"(?P<extensions>(?:ext-[0-9]-\w[\w.-]* sha256:[a-f0-9]{64}\n)*)"
    rb"oid sha256:(?P<oid>[a-f0-9]{64})\nsize (?P<size>\+?[0-9]+)"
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


def check_member(found, path, entry, data, allowed):
    match = POINTER.fullmatch(data.strip().replace(b"\r\n", b"\n"))
    if not match:
        return
    priorities = [line[4] for line in match["extensions"].splitlines()]
    if len(set(priorities)) != len(priorities):
        return
    digits = match["size"].lstrip(b"+0") or b"0"
    if len(digits) > 19 or int(digits) > 2**63 - 1:
        return
    found.append(dict(path=path, entry=entry, oid=match["oid"].decode("ascii"),
                      expected_bytes=int(digits), allowed=path in allowed))


class RequiredAssets:
    def __init__(self, names):
        self.state = dict.fromkeys(names, "missing")
        if "" in self.state:
            raise ValueError("Expected a nonempty asset path")

    def observe(self, name, regular, size):
        if name not in self.state:
            return
        if self.state[name] != "missing":
            self.state[name] = "duplicate"
        elif not regular:
            self.state[name] = "nonregular"
        else:
            self.state[name] = None if size else "empty"

    def failures(self, pointers):
        for item in pointers:
            name = item["path"]
            if name in self.state and self.state[name] is None:
                self.state[name] = "pointer"
        return [dict(path=name, reason=value) for name, value in self.state.items() if value]


def report_for(found, entries, regular, assets):
    issues = [p for p in found if not p["allowed"]]
    report = dict(entries=entries, regular_files=regular, pointers=found,
                  unexpected=len(issues), expected_bytes=sum(p["expected_bytes"] for p in issues))
    if assets.state:
        report["asset_failures"] = assets.failures(found)
    return report


def scan_directory(root, allow=(), max_mib=4096, max_entries=200000, *, require_asset=()):
    """Inspect a stable directory tree without opening large files."""
    root = Path(root)
    assets = RequiredAssets(require_asset)
    allowed = set(allow)
    found = []
    regular = entries = total = 0
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        if (stat.S_ISLNK(info.st_mode) or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError(f"Linked or reparse path in directory scan: {path}")
        if path != root:
            entries += 1
            if assets.state:
                assets.observe(path.relative_to(root).as_posix(), stat.S_ISREG(info.st_mode), info.st_size)
        if stat.S_ISDIR(info.st_mode):
            children = []
            for child in path.iterdir():
                if entries + len(pending) + len(children) >= max_entries:
                    raise ValueError("Too many directory entries")
                children.append(child)
            pending.extend(sorted(children, key=lambda p: p.name, reverse=True))
            continue
        if path == root or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Expected directory root and regular files: {path}")
        regular += 1
        if 0 < info.st_size < 1024:
            total += info.st_size
            if total > max_mib * 1024 * 1024:
                raise ValueError("Directory candidate bytes exceed --max-mib")
            with path.open("rb") as stream:
                data = stream.read(1024)
            if len(data) != info.st_size:
                raise ValueError(f"File size changed during scan: {path}")
            check_member(found, path.relative_to(root).as_posix(), entries, data, allowed)
    return report_for(found, entries, regular, assets)


def scan_zip(raw, allow=(), max_mib=4096, max_entries=200000, *, require_asset=()):
    found = []
    regular = total = 0
    assets = RequiredAssets(require_asset)
    allowed = set(allow)
    with zipfile.ZipFile(raw) as archive:
        items = archive.infolist()
        if len(items) > max_entries:
            raise ValueError("Too many ZIP entries")
        for entry, item in enumerate(items, 1):
            total += item.file_size
            if total > max_mib * 1024 * 1024:
                raise ValueError("Uncompressed ZIP exceeds --max-mib")
            if item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError("ZIP requires unencrypted stored or deflated members")
            if item.orig_filename != item.filename:
                raise ValueError("Ambiguous ZIP name")
            kind = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
            plain = not item.is_dir() and kind in (0, stat.S_IFREG)
            assets.observe(item.filename, plain, item.file_size)
            size = 0
            data = b""
            with archive.open(item) as member:
                while True:
                    chunk = member.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    if plain and item.file_size < 1024:
                        data += chunk
            if size != item.file_size:
                raise ValueError("Incomplete ZIP member")
            if plain:
                regular += 1
                if 0 < size < 1024:
                    check_member(found, item.filename, entry, data, allowed)
    return report_for(found, len(items), regular, assets)


def scan(raw, allow=(), max_mib=4096, max_entries=200000, *, require_asset=()):
    """Read one TAR or gzip TAR from a buffered binary stream."""
    found = []
    regular = entries = 0
    assets = RequiredAssets(require_asset)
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
            assets.observe(item.name, item.isfile(), item.size)
            if not item.isfile():
                continue
            regular += 1
            if not 0 < item.size < 1024:
                continue
            with archive.extractfile(item) as member:
                data = member.read()
            check_member(found, item.name, entries, data, allowed)
        # Require both zero blocks and consume the trailer to validate gzip CRC.
        if archive.fileobj.read(512) != bytes(512):
            raise ValueError("Missing second TAR end marker")
        while True:
            block = archive.fileobj.read(65536)
            if not block:
                break
            if block.strip(b"\0"):
                raise ValueError("Unexpected content after TAR end markers")
    return report_for(found, entries, regular, assets)


def scan_tar_member(raw, name, allow=(), max_mib=4096, max_entries=200000, *, require_asset=()):
    """Scan exactly one named TAR or gzip TAR in a seekable ZIP."""
    with zipfile.ZipFile(raw) as archive:
        items = archive.infolist()
        if len(items) > max_entries:
            raise ValueError("Too many ZIP entries")
        matches = [item for item in items if name in (item.filename, item.orig_filename)]
        if len(matches) != 1:
            raise ValueError("Expected exactly one matching TAR member")
        item = matches[0]
        kind = stat.S_IFMT(item.external_attr >> 16) if item.create_system == 3 else 0
        if (not name or item.filename != item.orig_filename or item.is_dir()
                or kind not in (0, stat.S_IFREG)):
            raise ValueError("Expected a regular ZIP member with an unambiguous name")
        if item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError("Expected an unencrypted stored or deflated TAR member")
        if item.file_size > max_mib * 1024 * 1024:
            raise ValueError("Selected ZIP member exceeds --max-mib")
        with archive.open(item) as member:
            report = scan(member, allow, max_mib, max_entries, require_asset=require_asset)
            if member.read(1) or member.tell() != item.file_size:
                raise ValueError("Incomplete ZIP member")
        report["tar_member"] = name
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", help="archive or directory path, or - for TAR stdin")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--zip", action="store_true", help="read a ZIP file by path instead")
    modes.add_argument("--tar-member", metavar="NAME",
                       help="scan one exact TAR or gzip TAR member of a ZIP file")
    modes.add_argument("--directory", action="store_true", help="scan a staged directory")
    parser.add_argument("--require-asset", action="append", default=[], metavar="PATH",
                        help="require a unique nonempty regular file without a pointer (repeatable)")
    parser.add_argument("--allow", action="append", default=[], metavar="PATH",
                        help="exact reported path of an intentional pointer (repeatable)")
    parser.add_argument("--max-mib", type=int, default=4096,
                        help="uncompressed archive or directory candidate MiB (default 4096)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if (args.zip or args.directory or args.tar_member is not None) and args.archive == "-":
        parser.error("only TAR mode accepts stdin")
    if args.max_mib <= 0:
        parser.error("--max-mib must be positive")
    try:
        if args.directory:
            report = scan_directory(args.archive, args.allow, args.max_mib, require_asset=args.require_asset)
        elif args.archive == "-":
            report = scan(sys.stdin.buffer, args.allow, args.max_mib, require_asset=args.require_asset)
        else:
            with open(args.archive, "rb") as raw:
                if args.tar_member is not None:
                    report = scan_tar_member(raw, args.tar_member, args.allow, args.max_mib, require_asset=args.require_asset)
                else:
                    scanner = scan_zip if args.zip else scan
                    report = scanner(raw, args.allow, args.max_mib, require_asset=args.require_asset)
    except (OSError, tarfile.TarError, ValueError, EOFError, zlib.error,
            OverflowError, RecursionError, zipfile.BadZipFile, RuntimeError) as exc:
        print("Cannot complete scan:", ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if "tar_member" in report:
            print("TAR member:", ascii(report["tar_member"]))
        for failure in report.get("asset_failures", []):
            print("asset", failure["reason"], ascii(failure["path"]))
        for row in report["pointers"]:
            status = "allowed" if row["allowed"] else "pointer"
            print(status, ascii(row["path"]), row["expected_bytes"], "bytes")
        print(f"{report['regular_files']} regular files, {report['unexpected']} unexpected "
              f"pointers ({report['expected_bytes']} declared bytes)")
    return int(bool(report["unexpected"] or report.get("asset_failures")))


if __name__ == "__main__":
    sys.exit(main())
