"""Source and installed CLI contracts, including non-destructive startup."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from hostlens.cli import main
from hostlens.service import load_config
from hostlens.workspace import prepare, doctor


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()/"space 本机"

    def call(self, *args):
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):
            code=main(["--home",str(self.base),*args])
        return code,out.getvalue(),err.getvalue()

    def test_doctor_is_read_only_and_anonymous(self):
        rc,out,err=self.call("--doctor","--json")
        self.assertEqual(rc,0,err)
        self.assertTrue(json.loads(out)["ok"])
        self.assertFalse(self.base.exists())
        self.assertNotIn(self.base.parent.name,out)

    def test_invalid_config_returns_nonzero_without_printing_path(self):
        self.base.mkdir()
        (self.base/"config.json").write_text('{"private-filename": 1}')
        rc,out,err=self.call("--doctor","--json")
        self.assertEqual(rc,1)
        self.assertFalse(json.loads(out)["ok"])
        self.assertNotIn("private-filename",out+err)
        self.assertNotIn(self.base.parent.name,out+err)

    def test_prepare_does_not_replace_personal_files_or_reset_config(self):
        folder=self.base/"watch"
        folder.mkdir(parents=True)
        sample=folder/"policy.txt"
        sample.write_bytes(b"original")
        prepare(self.base)
        self.assertEqual(load_config(self.base)["watch_dirs"],[folder])
        path=self.base/"config.json"
        text=path.read_text().replace('"interval": 5','"interval": 17')
        path.write_text(text)
        prepare(self.base)
        self.assertEqual(sample.read_bytes(),b"original")
        self.assertEqual(load_config(self.base)["interval"],17)

    def test_deleted_sample_not_recreated(self):
        prepare(self.base)
        path=self.base/"watch"/"policy.txt"
        path.unlink()
        prepare(self.base)
        self.assertFalse(path.exists())

    def test_missing_config_with_existing_database_is_explicit(self):
        (self.base/".hostlens").mkdir(parents=True)
        (self.base/".hostlens"/"monitor.sqlite3").touch()
        self.assertFalse(doctor(self.base)["ok"])
        with self.assertRaises(ValueError):
            prepare(self.base)
        self.assertFalse((self.base/"config.json").exists())

    def test_export_is_deterministic_and_no_overwrite(self):
        a,b=self.base.parent/"a.html",self.base.parent/"b.html"
        self.assertEqual(self.call("--export-demo",str(a))[0],0)
        self.assertEqual(self.call("--export-demo",str(b))[0],0)
        self.assertEqual(a.read_bytes(),b.read_bytes())
        self.assertFalse(self.base.exists())
        b.write_bytes(b"keep")
        self.assertEqual(self.call("--export-demo",str(b))[0],1)
        self.assertEqual(b.read_bytes(),b"keep")

    def test_file_lab_never_initializes_live_home(self):
        rc,out,err=self.call("--file-lab")
        self.assertEqual(rc,0,err)
        self.assertIn("6/6",out)
        self.assertFalse(self.base.exists())

    def test_invalid_port_and_json_args(self):
        for flag in [("--port","65536"),("--port","-1"),("--json",),("--once","--doctor")]:
            with self.assertRaises(SystemExit):
                self.call(*flag)
        self.assertFalse(self.base.exists())

    def test_private_files_do_not_follow_links(self):
        from hostlens.service import project_lock
        private = self.base / ".hostlens"
        private.mkdir(parents=True)
        other = self.base.parent / "outside"
        other.write_bytes(b"keep")
        for name in ("monitor.lock", "monitor.sqlite3", "monitor.sqlite3-shm",
                     "monitor.sqlite3-wal", "monitor.sqlite3-journal"):
            with self.subTest(path=name):
                link = private / name
                try:
                    link.symlink_to(other)
                except (NotImplementedError, OSError):
                    self.skipTest("File links unavailable")
                with self.assertRaises(RuntimeError), project_lock(private):
                    self.fail("Redirected workspace accepted")
                self.assertFalse(doctor(self.base)["ok"])
                self.assertEqual(other.read_bytes(), b"keep")
                link.unlink()

    def test_reject_multiply_linked_sqlite_before_prepare(self):
        private = self.base / ".hostlens"
        private.mkdir(parents=True)
        target = self.base.parent / "shared"
        target.write_bytes(b"preserve")
        try:
            (private / "monitor.sqlite3").hardlink_to(target)
        except (NotImplementedError, OSError):
            self.skipTest("Hard links unavailable")
        with self.assertRaisesRegex(RuntimeError, "独立"):
            prepare(self.base)
        self.assertFalse((self.base / "config.json").exists())
        self.assertEqual(target.read_bytes(), b"preserve")

    def test_reject_non_file_lock_before_writing_data(self):
        lock = self.base / ".hostlens" / "monitor.lock"
        lock.mkdir(parents=True)
        self.assertFalse(doctor(self.base)["ok"])
        with self.assertRaises(RuntimeError):
            prepare(self.base)
        self.assertTrue(lock.is_dir())
        self.assertFalse((self.base / "watch").exists())
