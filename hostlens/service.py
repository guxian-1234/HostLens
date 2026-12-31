"""Single writer for sampling and triage. A failed read never replaces a good snapshot."""
from collections import deque
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time
import traceback

from .collect import Collector, is_link
from .rules import RULES, catalog
from .store import Store
from .defense import Defense
from . import pins, audit, scenes, batches, health


def load_config(base):
    return validate_config(base, json.loads((base / "config.json").read_text(encoding="utf-8-sig")))


def validate_config(base, options):
    expected = {"interval", "watch_dirs", "burst_threshold", "disabled_rules"}
    if (not isinstance(options, dict) or set(options)-{"windows_audit","capture_scenes","login_threshold"} != expected or
            type(options.get("windows_audit",False)) is not bool or
            type(options.get("capture_scenes",False)) is not bool):
        raise ValueError("请参照 README 检查 config.json 的配置项")
    login = options.get("login_threshold",audit.THRESHOLD)
    if type(login) is not int or not 2 <= login <= 20:
        raise ValueError("login_threshold 应为 2 到 20 之间的整数")
    for name, start, end in (("interval", 2, 300), ("burst_threshold", 2, 500)):
        value = options[name]
        if type(value) is not int or not start <= value <= end:
            raise ValueError(f"{name} 应为 {start} 到 {end} 之间的整数")
    if not isinstance(options["disabled_rules"], list) or any(
            type(k) is not str or k not in RULES for k in options["disabled_rules"]):
        raise ValueError("disabled_rules 包含未知规则")
    dirs = options["watch_dirs"]
    if not isinstance(dirs, list) or len(dirs) > 5:
        raise ValueError("watch_dirs 应为数组，最多 5 个本地目录")
    roots = []
    for name in dirs:
        if not isinstance(name, str) or not name.strip() or name.startswith(("//", "\\\\")):
            raise ValueError("请提供有效的本机目录")
        path = Path(os.path.abspath(base / Path(name).expanduser()))
        if path.is_symlink() or path.resolve() != path:
            raise ValueError("请直接指定本地目录，不使用目录链接")
        private = base / ".hostlens"
        if path.is_relative_to(private) or private.is_relative_to(path):
            raise ValueError("监控范围不能包含数据库目录 .hostlens")
        if any(path.is_relative_to(other) or other.is_relative_to(path) for other in roots):
            raise ValueError("请勿配置重复或嵌套的监控目录")
        roots.append(path)
    return dict(options, watch_dirs=roots)


def check_private_files(folder):
    """Reject existing redirected state files before opening a lock or SQLite."""
    try:
        info = folder.lstat()
    except FileNotFoundError:
        return
    if is_link(info) or not stat.S_ISDIR(info.st_mode) or folder.resolve() != folder:
        raise RuntimeError("本地数据目录不支持链接")
    names = ["monitor.lock", "monitor.sqlite3", "monitor.sqlite3-wal",
             "monitor.sqlite3-shm", "monitor.sqlite3-journal"]
    for name in names:
        try:
            info = (folder / name).lstat()
        except FileNotFoundError:
            continue
        if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise RuntimeError("数据文件和锁文件必须是独立的本地普通文件，请检查 .hostlens 目录")


@contextmanager
def project_lock(folder):
    """Avoid two samplers racing on the same persistent baseline."""
    folder.mkdir(mode=0o700, exist_ok=True)
    check_private_files(folder)
    with (folder / "monitor.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("项目已在运行，或无法锁定数据目录。请检查已有终端。") from exc
        yield


class Monitor:
    def __init__(self, base, options):
        self.options = options
        self.base = base
        self.scanner = Collector(options["watch_dirs"])
        self.session = secrets.token_hex(12)
        self.store = Store(base / ".hostlens/monitor.sqlite3")
        audit_enabled = options.get("windows_audit",False)
        key = audit.local_key(self.store.db) if audit_enabled and os.name == "nt" else None
        self.audit = audit.SecurityReader(audit_enabled, key)
        self.lock = threading.RLock()
        self.defense = Defense(self.store.db, self.lock)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="HostLens sampler", daemon=True)
        self.samples = deque(maxlen=30)
        self.snapshot = {}
        self.scopes = []
        self.failure = ""
        self.can_sample = base / "watch" in options["watch_dirs"] and "FIM-01" not in options["disabled_rules"]

    def sample(self):
        with self.lock:
            start = time.monotonic()
            rows = None
            try:
                rows = self.audit.poll()
                state, scopes, valid = self.scanner.read()
                state["audit"] = dict(self.audit.status)
                state["health"] = health.classify(state, scopes, valid)
                elapsed = round((time.monotonic() - start) * 1000)
                hits = self.store.record(state, scopes, valid, self.options, rows, timing=elapsed)
            except Exception:
                self.defense.observe({})
                self.failure = "最近一次采集失败，保留上次快照。请查看本地终端。"
                if rows is not None:
                    self.audit.next = 0
                try:
                    failed = health.failed_channels(os.name == "nt", self.options.get("windows_audit", False),
                                                    bool(self.options.get("watch_dirs")))
                    with self.store.db:
                        self.store.record_health(int(time.time()), failed,
                                                 round((time.monotonic()-start)*1000), True)
                except sqlite3.Error:
                    pass  # Diagnostics cannot replace a failed storage layer.
                raise
            if self.audit.status["code"] in ("denied","timeout","error","partial"):
                state["issues"].append(self.audit.status["message"])
            counts = [len(state[key]) for key in ("procs", "conns", "files", "startups")]
            self.scopes = scopes
            self.samples.append(dict(at=state["at"], counts=counts))
            self.defense.observe(state)
            self.snapshot = dict(state, mode="live", interval=self.options["interval"],
                                 duration=round((time.monotonic() - start) * 1000),
                                 roots=list(map(str, self.options["watch_dirs"])),
                                 canSample=self.can_sample,
                                 sampleRoot=str(self.base / "watch") if self.can_sample else None,
                                 captureScenes=self.options.get("capture_scenes", False),
                                 rules=catalog(self.options["disabled_rules"], state["windows"],
                                               self.options["burst_threshold"], self.audit.status["code"],
                                               self.options.get("login_threshold",audit.THRESHOLD)))
            self.failure = ""
            return hits

    def _run(self):
        while not self.stopping.wait(self.options["interval"]):
            try:
                hits = self.sample()
                if hits:
                    print(f"[{time.strftime('%H:%M:%S')}] {hits} rule hit(s). Check the HostLens dashboard.",
                          flush=True)
            except Exception:
                traceback.print_exc()

    def view(self, known_history=None):
        """Skip the history queries only for a matching, session-scoped revision."""
        with self.lock:
            db = self.store.db
            external = db.execute("PRAGMA data_version").fetchone()[0]
            tag = f"{self.session}-{db.total_changes - self.store.health_changes}-{external}"
            result = dict(self.snapshot, samples=list(self.samples),
                          pins=pins.list_pins(db, self.scopes), failure=self.failure,
                          defense=self.defense.view(), historyTag=tag, sameHistory=known_history == tag)
            if not result["sameHistory"]:
                result["events"] = self.store.events()
                result["pinLog"] = pins.recent_actions(db)
                result["auditRows"] = audit.recent(db)
                result["fileBatches"] = batches.recent(db)
            return result

    def health_view(self, hours):
        with self.lock:
            return health.series(self.store.db, int(time.time()), hours)

    def scene_view(self, ids):
        with self.lock:
            return scenes.read(self.store.db,ids)

    def set_pin(self, data):
        with self.lock:
            if data.get("operation") == "pin":
                # Re-read only the configured scopes, never a submitted path.
                self.sample()
            return pins.update_reference(self.store.db, self.scopes, data)

    def review(self, data):
        with self.lock:
            items = data["items"] if "items" in data else [{"id":data.get("id"), "rev":data.get("rev")}]
            self.store.review_many(items, data.get("status"), data.get("note", ""))

    def _watch_folder(self):
        root = self.base / "watch"
        if (not self.can_sample or not root.is_absolute() or str(root).startswith(("//", "\\\\"))
                or not root.is_dir() or is_link(root.lstat()) or root.resolve(strict=True) != root):
            raise ValueError("请确认 watch 为原始本地目录并启用 FIM-01")
        return root

    def open_watch_folder(self):
        """Open only the verified, configured watch directory in Windows Explorer."""
        opener = getattr(os, "startfile", None)
        if not opener:
            raise ValueError("请复制测试目录路径，在本机文件管理器中打开")
        try:
            with self.lock:
                root = self._watch_folder()
            opener(str(root), "open")
        except (OSError, NotImplementedError) as exc:
            raise ValueError("未能打开目录，请检查 watch 目录是否存在并可访问") from exc

    def exercise(self):
        """Create only a new, inert sample in the bundled watch folder. No user-specified paths."""
        with self.lock:
            root = self._watch_folder()
            if sum(1 for _ in root.glob("hostlens-test-*.txt")) >= 20:
                raise ValueError("已有 20 个验证文件，请先手动清理旧的验证文件")
            path = root / ("hostlens-test-" + secrets.token_hex(5) + ".txt")
            with path.open("x", encoding="utf-8") as out:
                out.write("HostLens FIM verification. This text file is safe to remove.\n")
            self.sample()
            return path.name

    def close(self):
        self.stopping.set()
        if self.thread.is_alive():
            self.thread.join()
        with self.lock:
            self.defense.closed = True
            self.store.close()
