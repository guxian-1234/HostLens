"""Release checks use only tiny temporary archives and a synthetic checkout."""
from contextlib import redirect_stdout
from hashlib import sha256
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

from scripts.check_artifacts import check, expected_names


class DistributionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.base = self.root / "src"
        self.dist = self.root / "out"
        self.dist.mkdir()
        self.version = "1.2.3"
        self.source, self.demo, self.wheel = (self.dist / name for name in expected_names(self.version))
        self.sums = self.dist / "SHA256SUMS.txt"
        self.info = "hostlens_monitor-1.2.3.dist-info/"
        data = {"HostLens-Demo.html": b"synthetic html", "LICENSE": b"MIT",
                "hostlens/__init__.py": b"package\n"}
        data["release-files.txt"] = ("\n".join(sorted([*data, "release-files.txt"])) + "\n").encode()
        with zipfile.ZipFile(self.source, "w") as out:
            for name, content in data.items():
                path = self.base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                out.writestr("HostLens/" + name, content)
        self.demo.write_bytes(data["HostLens-Demo.html"])
        self.entries = {"hostlens/__init__.py": b"package\n", self.info + "licenses/LICENSE": b"MIT",
                        self.info + "METADATA": b"Name: hostlens-monitor\nVersion: 1.2.3\n",
                        self.info + "entry_points.txt": b"[console_scripts]\nhostlens = hostlens.cli:main\n",
                        self.info + "WHEEL": b"", self.info + "RECORD": b"", self.info + "top_level.txt": b""}
        self.repack()

    def repack(self):
        with zipfile.ZipFile(self.wheel, "w") as out:
            for name, content in self.entries.items():
                out.writestr(name, content)
        self.sums.write_bytes("".join(
            f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in
            (self.source, self.wheel, self.demo)).encode())

    def verify(self):
        with redirect_stdout(io.StringIO()):
            check(self.dist, self.base, self.version)

    def test_matching_files(self):
        self.verify()

    def test_extra_local_data(self):
        (self.dist / "host.sqlite3").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected files"):
            self.verify()

    def test_demo_changed_after_packaging(self):
        self.demo.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Checksum"):
            self.verify()

    def test_rehashed_demo_still_has_to_match_checkout(self):
        self.demo.write_bytes(b"changed")
        self.repack()
        with self.assertRaisesRegex(ValueError, "Offline demo"):
            self.verify()

    def test_unlisted_member_is_not_extracted(self):
        with zipfile.ZipFile(self.source, "a") as out:
            out.writestr("HostLens/config.json", b"{}")
        self.repack()
        with self.assertRaisesRegex(ValueError, "file list"):
            self.verify()
        self.assertFalse((self.base / "config.json").exists())

    def test_wheel_different_source(self):
        self.entries["hostlens/__init__.py"] = b"other\n"
        self.repack()
        with self.assertRaisesRegex(ValueError, "checkout"):
            self.verify()

    def test_wheel_different_version(self):
        self.entries[self.info + "METADATA"] = b"Name: hostlens-monitor\nVersion: 1.2.2\n"
        self.repack()
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.verify()

    def test_wrong_command(self):
        self.entries[self.info + "entry_points.txt"] = b"[console_scripts]\nhostlens = obsolete:main\n"
        self.repack()
        with self.assertRaisesRegex(ValueError, "entry point"):
            self.verify()

    def test_repeated_checksum_does_not_hide_missing_item(self):
        line = self.sums.read_bytes().splitlines(keepends=True)[0]
        self.sums.write_bytes(line * 3)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()

    def test_duplicated_archive_path_is_rejected(self):
        with zipfile.ZipFile(self.source, "a") as out, self.assertWarns(UserWarning):
            out.writestr("HostLens/LICENSE", b"MIT")
        self.repack()
        with self.assertRaisesRegex(ValueError, "file list"):
            self.verify()
