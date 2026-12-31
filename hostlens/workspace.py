"""Bootstrap only the user's chosen workspace. Keep packaged resources read-only."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from . import __version__
from .collect import is_link
from .service import check_private_files, load_config, project_lock, validate_config
from .store import Store

SAMPLES = Path(__file__).resolve().parent / 'samples'
DEFAULTS = SAMPLES / "default.json"


def _regular(path):
    if path.is_symlink() or (path.exists() and (is_link(path.lstat()) or not path.is_file())):
        raise ValueError("配置只支持本地普通文件")


def prepare(base):
    """Do not reset old settings, re-seed deleted samples, or write through a link."""
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = base / "config.json"
    _regular(config)
    if config.exists():
        return
    with project_lock(base / ".hostlens"):
        _regular(config)
        if config.exists():
            return
        if (base / ".hostlens" / "monitor.sqlite3").exists():
            raise ValueError("发现已有历史但缺少 config.json，请先从私有备份恢复配置")
        data = DEFAULTS.read_bytes()
        validate_config(base, json.loads(data))
        watch = base / "watch"
        # Only populate a directory created by this initialisation.
        if not watch.exists():
            watch.mkdir(mode=0o700)
            with (watch / "policy.txt").open("xb") as stream:
                stream.write((SAMPLES / "policy.txt").read_bytes())
        elif not watch.is_dir() or is_link(watch.lstat()):
            raise ValueError("watch 必须为普通目录")
        with config.open("xb") as stream:
            stream.write(data)


def doctor(base):
    """Read-only preflight. No watched files, real DB, host data or exceptions in output."""
    from .web import render
    rows = []

    def check(label, fn):
        try:
            ok = bool(fn())
        except (ImportError, OSError, ValueError, RuntimeError, sqlite3.Error):
            ok = False
        rows.append(dict(name=label, ok=ok))

    def dependency():
        import psutil
        return psutil.__version__ == "7.2.2"

    def config():
        p = base / "config.json"
        check_private_files(base / ".hostlens")
        _regular(p)
        if p.exists():
            return load_config(base)
        if (base / ".hostlens" / "monitor.sqlite3").exists():
            return False
        return validate_config(base, json.loads(DEFAULTS.read_bytes()))

    def database():
        with closing(Store(":memory:")) as db:
            return db.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    check("Python 3.10+", lambda: sys.version_info >= (3, 10))
    check("psutil 7.2.2", dependency)
    check("SQLite 内存建表", database)
    check("配置、监控范围和数据文件类型", config)
    check("界面资源", lambda: "function healthPage(" in render())
    check("离线样本", lambda: all((SAMPLES / n).is_file() for n in
                                 ("default.json", "security.xml", "lab.json", "policy.txt")))
    return dict(version=__version__, ok=all(r["ok"] for r in rows), checks=rows)
