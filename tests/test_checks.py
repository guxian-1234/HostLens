"""End-to-end offline checks, separated from real device collection."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hostlens import __version__, checks
from hostlens.cli import main


ROOT = Path(__file__).resolve().parents[1]


class CheckTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="HostLens 验收 ")
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name).resolve()
        self.home = self.work / "untouched"

    def command(self, *options):
        return subprocess.run([sys.executable, "-E", "-s", "-S", "-X", "utf8", str(ROOT / "run.py"),
                               "--home", str(self.home), *options],
                              capture_output=True, cwd=self.work, encoding="utf-8", timeout=45)

    def test_without_site_packages_and_no_live_workspace(self):
        r = self.command("--check", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(set(data), {"schema", "source", "version", "platform", "python",
                                     "passed", "total", "ok", "checks"})
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["source"], "isolated")
        self.assertEqual((data["total"], data["passed"], data["ok"]), (8, 8, True))
        self.assertEqual([c["code"] for c in data["checks"]],
                         ["F01", "P01", "P02", "P03", "W01", "W02", "D01", "H01"])
        self.assertEqual(list(self.work.iterdir()), [])

    def test_report_from_cli_is_static_and_private(self):
        self.home.mkdir()
        config = self.home / "config.json"
        config.write_bytes(b"PERSONAL DO NOT PARSE")
        r = self.command("--check", "--report", "--no-browser")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("8/8", r.stdout)
        folder = self.work / "TestResults"
        [report] = folder.glob("HostLens-Check-*.html")
        page = report.read_text(encoding="utf-8")
        self.assertIn('default-src \'none\'', page)
        self.assertEqual(page.count('class="ok"'), 8)
        for pattern in ("<script", "PERSONAL", self.work.name, "policy.txt", "127.0.0.1",
                        "http://", "https://", "UpdateHelper.exe", "monitor.sqlite3"):
            self.assertNotIn(pattern, page)
        self.assertEqual(list(self.home.iterdir()), [config])
        self.assertEqual(config.read_bytes(), b"PERSONAL DO NOT PARSE")

    def test_failure_is_isolated_and_does_not_leak_exception(self):
        for error in (OSError, sqlite3.Error, RuntimeError):
            with self.subTest(error=error):
                def fail():
                    raise error("private-user-name")
                trial = (("X", "A", "success", fail), ("Y", "B", "success", lambda: True))
                with patch.object(checks, "TESTS", trial), redirect_stdout(StringIO()) as out:
                    self.assertEqual(main(["--check", "--json"]), 1)
                data = json.loads(out.getvalue())
                self.assertFalse(data["ok"])
                self.assertEqual([item["ok"] for item in data["checks"]], [False, True])
                self.assertNotIn("private-user-name", out.getvalue() + checks.render(data))
                self.assertIn('class="fail"', checks.render(data))

    def test_unexpected_return_never_counts_as_success(self):
        with patch.object(checks, "TESTS", (("A", "A", "ok", lambda: "PASS"),)):
            self.assertEqual(checks.evaluate()["passed"], 0)

    def test_escape_report_text(self):
        with patch.object(checks, "TESTS", (("A", "<script>test", "a&b", lambda: True),)):
            page = checks.render(checks.evaluate())
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("a&amp;b", page)

    def test_no_overwrite_when_names_collide(self):
        data = checks.evaluate()
        with patch.object(checks, "datetime") as clock:
            clock.now.return_value.strftime.return_value = "fixed"
            first = checks.save_report(data, self.work)
            first.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                checks.save_report(data, self.work)
        self.assertEqual(first.read_bytes(), b"existing")

    def test_no_forward_to_symlink_directory(self):
        self.home.mkdir()
        try:
            (self.work / "TestResults").symlink_to(self.home, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("Directory links unavailable")
        with self.assertRaises(ValueError):
            checks.save_report(checks.evaluate(), self.work)
        self.assertFalse(list(self.home.iterdir()))

    def test_report_error_not_mislabeled_as_success(self):
        (self.work / "TestResults").write_bytes(b"reserved")
        r = self.command("--check", "--json", "--report")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertEqual((self.work / "TestResults").read_bytes(), b"reserved")

    def test_browser_fallback_and_silent_json(self):
        for args in ([], ["--no-browser"], ["--json"]):
            with patch("hostlens.cli.webbrowser.open", return_value=False) as browser, \
                    patch("hostlens.checks.save_report", return_value=self.work / "report.html"), \
                    redirect_stdout(StringIO()) as out:
                self.assertEqual(main(["--check", "--report", *args]), 0)
                if not args:
                    browser.assert_called_once_with((self.work / "report.html").as_uri())
                    self.assertIn("手动打开", out.getvalue())
                else:
                    browser.assert_not_called()

    def test_invalid_pairings_do_not_start_monitor(self):
        for pair in (["--report"], ["--check", "--once"], ["--check", "--doctor"],
                     ["--check", "--file-lab"], ["--check", "--export-demo", "a.html"]):
            with self.subTest(pair=pair), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                main(["--home", str(self.home), *pair])
        self.assertFalse(self.home.exists())
