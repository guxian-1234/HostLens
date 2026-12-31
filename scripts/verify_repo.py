"""Validate the public allow-list, generated demo, documentation and config defaults."""
from __future__ import annotations
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hostlens import __version__
from hostlens.demo import page
from hostlens.rules import RULES
if __package__:
    from .cover import cover
else:
    from cover import cover


def require(value, reason):
    if not value:
        raise ValueError(reason)


def public_paths(base=ROOT):
    listing = base / "release-files.txt"
    require(not listing.is_symlink(), "Manifest must be a regular file")
    names = listing.read_text(encoding="utf-8").splitlines()
    require(names and names == sorted(set(names)), "Manifest must be sorted and unique")
    for name in names:
        path = PurePosixPath(name)
        require(not path.is_absolute() and path.as_posix() == name and
                not set(path.parts) & {".", "..", ".git", ".venv", ".hostlens", "watch", "__pycache__", "TestResults"}
                and ":" not in name and "\\" not in name and not any(p.startswith(".env") for p in path.parts),
                f"Unexpected file in public list: {name}")
        require(path.name not in {"config.json", "monitor.lock"} and
                not re.search(r"\.(?:db|sqlite3?|log|pem|key|pfx|csv|pyc)(?:$|-)", name.lower()),
                f"Private file type: {name}")
        require(not name.startswith("HostLens-") or name == "HostLens-Demo.html",
                f"Local export is not a project resource: {name}")
        target = base / path
        require(target.is_file() and target.resolve() == target and not target.is_symlink(),
                f"Expected a regular file without links: {name}")
    return names


def contents(path):
    data = path.read_bytes()
    if path.suffix == ".bat":
        return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return data.replace(b"\r\n", b"\n")


def verify(base=ROOT):
    names = public_paths(base)
    if (base / ".git").exists():
        git = subprocess.check_output(["git", "ls-files", "-z"], cwd=base)
        tracked = set(git.decode("utf-8").rstrip("\0").split("\0"))
        require(tracked == set(names), "Tracked files differ from public allow-list: " +
                ", ".join(sorted(tracked ^ set(names))))
    require(contents(base / "docs/assets/coverage.svg") == cover().encode("utf-8"),
            "Regenerate the README chart with python scripts/cover.py")
    demo = contents(base / "HostLens-Demo.html")
    require(demo == page(), "Demo drifted. Run python build_demo.py and review the output.")
    require(b"connect-src 'none'" in demo and b"script-src 'sha256-" in demo, "Demo policy is missing")
    expected = {"interval": 5, "windows_audit": True, "capture_scenes": True, "login_threshold": 5,
                "watch_dirs": ["watch"], "burst_threshold": 8, "disabled_rules": []}
    defaults = json.loads((base / "hostlens/samples/default.json").read_bytes())
    require(defaults == expected, "Review bundled defaults before changing this guard")
    require((base / "requirements.txt").read_text().strip() in (base / "pyproject.toml").read_text(),
            "Package dependency and source installer disagree")
    require("MIT License" in (base / "LICENSE").read_text(encoding="utf-8"), "License is missing")
    for name in names:
        path = base / name
        data = contents(path)
        require(b"\x00" not in data, f"Unexpected binary data: {name}")
        require(not re.search(rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}", data),
                f"Potential credential in {name}")
        if name.endswith(".bat"):
            require(data.isascii() and data.startswith(b"@echo off\r\n"),f"Check launcher: {name}")
        if name.endswith(".md"):
            for link in re.findall(r"\]\(([^)\n]+)\)", data.decode("utf-8")):
                if link.startswith(("https://","http://","#")):
                    continue
                target = (path.parent / link.split("#")[0]).resolve()
                require(target.is_relative_to(base) and target.relative_to(base).as_posix() in names,
                        f"Broken local link in {name}: {link}")
    print(f"HostLens {__version__} • {len(names)} public files • {len(RULES)} rules")
    print("Offline fixture SHA-256", sha256(demo).hexdigest())
    return names


if __name__ == "__main__":
    verify()
