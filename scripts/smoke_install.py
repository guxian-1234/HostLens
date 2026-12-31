"""Black-box the installed package from outside its repository. No external network."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="HostLens 检查 ") as path:
        work = Path(path)
        home = work / "local data"

        def invoke(*args):
            return subprocess.run([sys.executable, "-I", "-X", "utf8", "-m", "hostlens",
                                   "--home", str(home), *args], cwd=work, check=True,
                                  encoding="utf-8", stdout=subprocess.PIPE).stdout

        assert json.loads(invoke("--doctor", "--json"))["ok"]
        assert "6/6" in invoke("--file-lab")
        trial = json.loads(invoke("--check", "--json"))
        assert trial["ok"] and trial["passed"] == trial["total"] == 8
        invoke("--export-demo", "preview.html")
        assert (work / "preview.html").read_bytes() == (BASE / "HostLens-Demo.html").read_bytes()
        assert not home.exists()
        invoke("--once")
        assert (home / ".hostlens/monitor.sqlite3").is_file()
        assert (home / "watch/policy.txt").is_file()
        print("Installed package, synthetic resources and isolated one-shot sample passed.")


if __name__ == "__main__":
    main()
