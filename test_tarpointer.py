import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile

from tarpointer import scan, scan_zip, scan_tar_member

POINTER = (b"version https://git-lfs.github.com/spec/v1\n"
           b"oid sha256:" + b"ab" * 32 + b"\nsize 32768\n")


def pack(*pairs):
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode="w") as archive:
        for path, content in pairs:
            entry = tarfile.TarInfo(path)
            if content is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "unused"
                archive.addfile(entry)
            else:
                entry.size = len(content)
                archive.addfile(entry, io.BytesIO(content))
    return target.getvalue()


def inspect(data, **options):
    return scan(io.BufferedReader(io.BytesIO(data)), **options)


class AssetCases(unittest.TestCase):
    def test_required_tar(self):
        data = pack(("ok", bytes(4096)), ("a", b""), ("b", None),
                    ("c", POINTER), ("d", b"x"), ("d", None))
        result = inspect(data, allow=["c"], require_asset=["ok", "a", "b", "c", "d", "D", "D"])
        self.assertEqual(result["unexpected"], 0)
        self.assertEqual(result["asset_failures"], [
            dict(path="a", reason="empty"), dict(path="b", reason="nonregular"),
            dict(path="c", reason="pointer"), dict(path="d", reason="duplicate"),
            dict(path="D", reason="missing")])
        self.assertNotIn("asset_failures", inspect(data))
        with self.assertRaises(ValueError):
            inspect(data, require_asset=[""])

    def test_required_directory(self):
        from tarpointer import scan_directory
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "data"
            folder.mkdir()
            (folder / "model").write_bytes(bytes(3000))
            result = scan_directory(root, require_asset=["data/model", "data"])
            self.assertEqual(result["asset_failures"], [dict(path="data", reason="nonregular")])


class ZipCases(unittest.TestCase):
    def test_required_zip(self):
        data = self.pack(("a", b"x"), ("a", b"y"), ("b", POINTER),
                         ("pkg.tgz", gzip.compress(pack(("model", b"abc")))))
        result = scan_zip(io.BytesIO(data), require_asset=["a", "b"])
        self.assertEqual(result["asset_failures"], [
            dict(path="a", reason="duplicate"), dict(path="b", reason="pointer")])
        result = scan_tar_member(io.BytesIO(data), "pkg.tgz", require_asset=["model", "a"])
        self.assertEqual(result["asset_failures"], [dict(path="a", reason="missing")])

    def pack(self, *pairs, compression=zipfile.ZIP_DEFLATED):
        target = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(target, "w", compression) as archive:
            warnings.filterwarnings("ignore", message="Duplicate name")
            for name, content in pairs:
                archive.writestr(name, content)
        return target.getvalue()

    def test_inner_tar(self):
        data = pack(("package/a", POINTER), ("package/b", b"ok"))
        for payload in (data, gzip.compress(data)):
            raw = self.pack(("other", POINTER), ("dist/p.tgz", payload))
            result = scan_tar_member(io.BytesIO(raw), "dist/p.tgz", ["package/a"])
            self.assertEqual(result["tar_member"], "dist/p.tgz")
            self.assertEqual(result["entries"], 2)
            self.assertEqual(result["unexpected"], 0)
            self.assertEqual(result["pointers"][0]["path"], "package/a")
            self.assertEqual(scan_tar_member(io.BytesIO(raw), "dist/p.tgz")["unexpected"], 1)

    def test_inner_requires_unique_regular_file(self):
        data = pack(("a", POINTER))
        info = zipfile.ZipInfo("p")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        for raw in (self.pack(("p", data), ("p", data)), self.pack(("P", data)),
                    self.pack((info, data))):
            with self.assertRaises(ValueError):
                scan_tar_member(io.BytesIO(raw), "p")

    def test_inner_limits(self):
        data = pack(("a", bytes(1048577)))
        for payload in (data, gzip.compress(data)):
            with self.assertRaises(ValueError):
                scan_tar_member(io.BytesIO(self.pack(("p", payload))), "p", max_mib=1)
        with self.assertRaises(ValueError):
            scan_tar_member(io.BytesIO(self.pack(("p", pack(("a", b""), ("b", b""))))),
                            "p", max_entries=1)

    def test_inner_corrupt(self):
        data = gzip.compress(pack(("a", POINTER)))
        raw = self.pack(("p", data[:-8] + bytes(8)))
        with self.assertRaises(gzip.BadGzipFile):
            scan_tar_member(io.BytesIO(raw), "p")

    def test_duplicate_entries(self):
        data = self.pack(("a/", b""), ("a/x", b"content"), ("a/x", POINTER),
                         ("example", POINTER), ("empty", b""))
        result = scan_zip(io.BytesIO(data), ["example"])
        self.assertEqual([p["entry"] for p in result["pointers"]], [3, 4])
        self.assertEqual(result["regular_files"], 4)
        self.assertEqual(result["expected_bytes"], 32768)

    def test_symlink(self):
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        self.assertEqual(scan_zip(io.BytesIO(self.pack((info, POINTER))))["regular_files"], 0)

    def test_limits(self):
        data = self.pack(("asset", bytes(1048577)))
        with self.assertRaises(ValueError):
            scan_zip(io.BytesIO(data), max_mib=1)
        with self.assertRaises(ValueError):
            scan_zip(io.BytesIO(data), max_entries=0)

    def test_crc_large_member(self):
        data = self.pack(("x", POINTER), ("big", b"Q"*100000), compression=zipfile.ZIP_STORED)
        with self.assertRaises(zipfile.BadZipFile):
            scan_zip(io.BytesIO(data.replace(b"QQQQ", b"BAD!", 1)))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset.zip"
            cmd = [sys.executable, str(Path(__file__).with_name("tarpointer.py")),
                   "--zip", "--json", path]
            for data, code in [(self.pack(("x", POINTER)), 1), (self.pack(), 0), (b"bad", 2)]:
                path.write_bytes(data)
                result = subprocess.run(cmd, capture_output=True)
                self.assertEqual(result.returncode, code, result.stderr)
                if code != 2:
                    self.assertEqual(json.loads(result.stdout)["unexpected"], code)
                else:
                    self.assertFalse(result.stdout)


class Cases(unittest.TestCase):
    def cli(self, data, code, *args):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("tarpointer.py")),
                                 "-", "--json", *args], input=data, capture_output=True)
        self.assertEqual(result.returncode, code, result.stderr)
        if code == 2:
            self.assertFalse(result.stdout)
            self.assertTrue(result.stderr)
        else:
            return json.loads(result.stdout)

    def test_gzip_mixed(self):
        name = "数据/" + "a" * 120
        data = pack(("alias", None), ("large", bytes(130000)), (name, POINTER))
        result = self.cli(gzip.compress(data), 1)
        self.assertEqual(result["regular_files"], 2)
        self.assertEqual(result["pointers"], [dict(path=name, entry=3, oid="ab"*32,
                         expected_bytes=32768, allowed=False)])

    def test_allow_exact(self):
        data = pack(("dir/x", POINTER), ("dir/y", POINTER))
        result = self.cli(data, 1, "--allow", "dir/x", "--allow", "dir/*")
        self.assertEqual(result["expected_bytes"], 32768)
        self.assertTrue(self.cli(data, 0, "--allow", "dir/x",
                                 "--allow", "dir/y")["pointers"][1]["allowed"])

    def test_line_endings_and_extensions(self):
        old = POINTER.replace(b"git-lfs", b"hawser")
        extended = POINTER.replace(b"oid ", b"ext-0-demo sha256:" + b"a"*64 + b"\noid ")
        data = pack(("old", old), ("win", POINTER.replace(b"\n", b"\r\n")), ("ext", extended))
        self.assertEqual(inspect(data)["unexpected"], 3)

    def test_alpha_and_outer_whitespace(self):
        alpha = POINTER.replace(b"https://git-lfs.github.com/spec/v1", b"http://git-media.io/v/2")
        data = pack(("alpha", alpha), ("outer", b" \n" + POINTER + b"\t "),
                    ("internal", POINTER.replace(b"oid ", b" oid ")))
        self.assertEqual([p["path"] for p in inspect(data)["pointers"]], ["alpha", "outer"])

    def test_int64_sizes(self):
        sizes = [b"0", b"+0001", b"0"*700 + b"25", b"9223372036854775807",
                 b"9223372036854775808", b"-1", b"9"*700]
        data = pack(*[(str(i), POINTER.replace(b"32768", size)) for i, size in enumerate(sizes)])
        self.assertEqual([p["expected_bytes"] for p in inspect(data)["pointers"]],
                         [0, 1, 25, 2**63-1])

    def test_extension_priority_and_object(self):
        ext = b"ext-0-Text_filter sha256:" + b"a"*64 + b"\n"
        second = ext.replace(b"Text_filter", b"demo")
        cases = [ext, ext + second, ext + second.replace(b"-0-", b"-1-"), b"ext-0-demo bad\n"]
        data = pack(*[(str(i), POINTER.replace(b"oid ", line + b"oid "))
                      for i, line in enumerate(cases)])
        self.assertEqual([p["path"] for p in inspect(data)["pointers"]], ["0", "2"])

    def test_non_pointers(self):
        data = pack(("empty", b""), ("doc", POINTER + b"tutorial"),
                    ("partial", POINTER[:-10]), ("blob", bytes(4096)))
        self.assertEqual(self.cli(data, 0)["unexpected"], 0)

    def test_duplicates(self):
        self.assertEqual(inspect(pack(("a", POINTER), ("a", POINTER)))["expected_bytes"], 65536)

    def test_truncated(self):
        data = pack(("x", POINTER))
        for invalid in [b"", b"hello", data[:1024], data[:1536], gzip.compress(data)[:-3]]:
            self.cli(invalid, 2)

    def test_header_corruption(self):
        data = bytearray(pack(("x", b"x"), ("y", POINTER)))
        data[1024] ^= 1
        self.cli(data, 2)

    def test_bad_crc(self):
        data = bytearray(gzip.compress(pack(("a", POINTER))))
        data[-8] ^= 1
        self.cli(data, 2)

    def test_chunked(self):
        class TinyReads(io.BytesIO):
            def readinto(self, buf):
                return super().readinto(memoryview(buf)[:1])

        raw = TinyReads(gzip.compress(pack(("a", POINTER))))
        self.assertEqual(scan(io.BufferedReader(raw))["unexpected"], 1)

    def test_trailing(self):
        self.cli(pack() + pack(("x", POINTER)), 2)

    def test_limits(self):
        self.cli(gzip.compress(pack(("large", bytes(1100000)))), 2, "--max-mib", "1")
        with self.assertRaises(ValueError):
            inspect(pack(("a", b""), ("b", b"")), max_entries=1)

    def test_git_lfs(self):
        if not shutil.which("git") or subprocess.run(
                ["git", "lfs", "version"], capture_output=True).returncode:
            self.skipTest("Git LFS unavailable")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"payload" * 999)
            pointer = subprocess.check_output(
                ["git", "lfs", "pointer", "--file=" + str(path)], cwd=folder)
            self.assertEqual(inspect(pack(("file", pointer)))["expected_bytes"], path.stat().st_size)
            stage = Path(folder) / "stage"
            stage.mkdir()
            (stage / "asset").write_bytes(pointer)
            from tarpointer import scan_directory
            self.assertEqual(scan_directory(stage)["expected_bytes"], path.stat().st_size)


class DirectoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def cli(self, code, *args):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("tarpointer.py")),
                                 "--directory", str(self.root), "--json", *args],
                                capture_output=True)
        self.assertEqual(result.returncode, code, result.stderr)
        if code == 2:
            self.assertFalse(result.stdout)
        else:
            return json.loads(result.stdout)

    def test_nested_and_allowed(self):
        folder = self.root / "模型 1"
        folder.mkdir()
        (folder / "a.bin").write_bytes(POINTER)
        (self.root / ".hidden").write_bytes(POINTER)
        (self.root / "empty").touch()
        with (self.root / "large").open("wb") as out:
            out.truncate(2 * 1024 * 1024)
        result = self.cli(1, "--max-mib", "1", "--allow", ".hidden")
        self.assertEqual((result["entries"], result["regular_files"]), (5, 4))
        self.assertEqual(result["expected_bytes"], 32768)
        self.assertEqual([p["path"] for p in result["pointers"]], [".hidden", "模型 1/a.bin"])
        self.cli(0, "--allow", ".hidden", "--allow", "模型 1/a.bin")

    def test_limits(self):
        from tarpointer import scan_directory
        (self.root / "a").touch()
        (self.root / "b").touch()
        with self.assertRaises(ValueError):
            scan_directory(self.root, max_entries=1)
        self.cli(2, "--zip")
        self.root = self.root / "a"
        self.cli(2)

    def test_link_rejected(self):
        folder = self.root / "target"
        folder.mkdir()
        link = self.root / "link"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(folder)],
                           check=True, capture_output=True)
        else:
            link.symlink_to(folder, target_is_directory=True)
        self.cli(2)
        self.root = link
        self.cli(2)

    def test_empty(self):
        self.assertEqual(self.cli(0)["entries"], 0)

    def test_large_files_not_opened(self):
        from unittest.mock import patch
        from tarpointer import scan_directory
        (self.root / "large").write_bytes(bytes(1024))
        with patch.object(Path, "open", side_effect=AssertionError("unexpected read")):
            self.assertEqual(scan_directory(self.root)["regular_files"], 1)

    def test_candidate_budget(self):
        from tarpointer import scan_directory
        (self.root / "a").write_bytes(POINTER)
        with self.assertRaises(ValueError):
            scan_directory(self.root, max_mib=0)


if __name__ == "__main__":
    unittest.main()
