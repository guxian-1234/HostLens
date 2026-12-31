"""Windows launcher. Reuse a dedicated environment without changing global packages."""
from pathlib import Path
import subprocess
import sys
import venv

BASE = Path(__file__).resolve().parent
ENV = BASE / ".venv"


def launch():
    if sys.version_info < (3, 10):
        print("Please install Python 3.10 or later from python.org.")
        return 1
    if "--protection-check" in sys.argv:
        return subprocess.call([sys.executable, "-E", "-s", "-S", "-X", "utf8",
                                "-m", "hostlens.protection_check"], cwd=BASE)
    if "--check" in sys.argv:
        args = [sys.executable, "-E", "-s", "-S", "-X", "utf8", "run.py", "--check", "--report"]
        if "--no-browser" in sys.argv:
            args.append("--no-browser")
        return subprocess.call(args, cwd=BASE)
    if "--filelab" in sys.argv:
        return subprocess.call([sys.executable, "-E", "-s", "-X", "utf8", "run_files.py"], cwd=BASE)
    if "--lab" in sys.argv:
        return subprocess.call([sys.executable, "-E", "-s", "-X", "utf8", "run_lab.py"], cwd=BASE)
    if "--replay" in sys.argv:
        return subprocess.call([sys.executable, "-E", "-s", "-X", "utf8", "replay_audit.py"], cwd=BASE)
    if "--settings" in sys.argv:
        return subprocess.call([sys.executable, "-E", "-s", "-X", "utf8", "settings.py"], cwd=BASE)
    exe = ENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not exe.is_file():
        print("[1/3] Creating project virtual environment...", flush=True)
        venv.EnvBuilder(with_pip=True).create(ENV)
    pin = (BASE / "requirements.txt").read_text(encoding="ascii").strip().split("==")[1]
    check = [str(exe), "-I", "-c", "import psutil,sys;sys.exit(psutil.__version__ != sys.argv[1])", pin]
    if subprocess.run(check, cwd=BASE, stderr=subprocess.DEVNULL).returncode:
        print("[2/3] Installing psutil into .venv (internet needed on first run)...", flush=True)
        subprocess.run([str(exe), "-I", "-m", "pip", "--disable-pip-version-check", "install",
                        "--only-binary=:all:", "--no-input", "-r", "requirements.txt"],
                       cwd=BASE, check=True)
    task = ["-m", "unittest", "discover", "-s", "tests", "-v"] if "--test" in sys.argv else ["run.py"]
    if "--doctor" in sys.argv:
        task = ["run.py", "--doctor"]
    print("[3/3] Starting HostLens...", flush=True)
    return subprocess.call([str(exe), "-E", "-s", "-X", "utf8", *task], cwd=BASE)


if __name__ == "__main__":
    try:
        raise SystemExit(launch())
    except KeyboardInterrupt:
        pass
    except (OSError, subprocess.CalledProcessError) as exc:
        print("Setup failed. Check your internet connection and Python installation.", exc)
        raise SystemExit(1)
