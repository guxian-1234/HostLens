"""Start the actual entry point in an isolated temporary copy and await a scheduled sample."""
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from urllib.parse import urlsplit


class EntryPointTest(unittest.TestCase):
    def test_automatic_sampling_cli(self):
        source = Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            for directory in ("hostlens",):
                shutil.copytree(source / directory, base / directory, ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copyfile(source / "run.py", base / "run.py")
            config = dict(watch_dirs=["watch"], interval=2, burst_threshold=8, disabled_rules=[])
            (base / "config.json").write_text(json.dumps(config), encoding="utf8")
            (base / "watch").mkdir()
            proc = subprocess.Popen([sys.executable, "-X", "utf8", "run.py", "--no-browser"],
                                    cwd=base, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, encoding="utf8")
            conn = None
            try:
                url = ""
                for line in proc.stdout:
                    if line.startswith("http://"):
                        url = line.strip()
                        break
                self.assertTrue(url, "HostLens failed to start")
                info = urlsplit(url)
                self.assertEqual(info.hostname, "127.0.0.1")
                headers = {"X-HostLens":info.fragment}
                conn = http.client.HTTPConnection(info.hostname, info.port, timeout=5)
                (base / "watch" / "probe.txt").write_text("non-sensitive test", encoding="utf8")
                deadline = time.monotonic() + 10
                observed = []
                while time.monotonic() < deadline:
                    conn.request("GET","/api/state",headers=headers)
                    res = conn.getresponse()
                    self.assertEqual(res.status, 200)
                    view = json.loads(res.read())
                    observed = [e for e in view["events"] if e["object"] == "probe.txt"]
                    if observed:
                        break
                    time.sleep(.25)
                self.assertEqual(len(observed), 1, "scheduled sampling did not emit a single event")
                self.assertEqual(observed[0]["rule"], "FIM-01")
                self.assertEqual(observed[0]["evidence"]["变化类型"], "新增")
                self.assertGreaterEqual(len(view["samples"]), 2)
            finally:
                if conn is not None:
                    conn.close()
                if proc.poll() is None:
                    proc.terminate()
                proc.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
