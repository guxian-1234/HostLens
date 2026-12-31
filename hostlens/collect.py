"""Local read-only collectors. Only digests, not file contents or command lines, leave this layer."""
from dataclasses import dataclass, field
from hashlib import sha256
import os
from pathlib import Path
import platform
import stat
import time

from .rules import temp_image

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_FILES = 500


@dataclass
class Scope:
    kind: str
    name: str
    items: dict = field(default_factory=dict)
    rows: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    def skip(self, reason):
        if reason not in self.issues:
            self.issues.append(reason)


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def fingerprint(path, initial, remaining):
    if initial.st_size > min(MAX_FILE, remaining):
        raise ValueError("超过单文件或目录读取上限")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as src:
        opened = os.fstat(src.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(initial, opened):
            raise ValueError("扫描期间文件发生替换")
        digest = sha256()
        size = 0
        while True:
            block = src.read(65536)
            if not block:
                break
            size += len(block)
            if size > min(MAX_FILE, remaining):
                raise ValueError("扫描期间文件超出大小限制")
            digest.update(block)
        final = os.fstat(src.fileno())
        if size != initial.st_size or final.st_mtime_ns != initial.st_mtime_ns:
            raise ValueError("扫描期间文件有写入")
    return digest.hexdigest()


def file_scope(root, system=False):
    """No recursive traversal of links. Make missing roots and truncated snapshots visible."""
    root = Path(root)
    result = Scope("hosts" if system else "files", str(root))
    remaining, visited = MAX_TOTAL, 0
    stack = [root]
    while stack:
        path = stack.pop()
        try:
            try:
                st = path.lstat()
            except FileNotFoundError:
                if system and path.parent.is_dir():
                    continue
                raise
            if is_link(st):
                result.skip("跳过链接或重解析点")
                continue
            if stat.S_ISDIR(st.st_mode) and not system:
                with os.scandir(path) as entries:
                    children = []
                    for entry in entries:
                        visited += 1
                        if visited > MAX_ENTRIES:
                            result.skip("超过 2000 个目录项")
                            break
                        children.append(Path(entry.path))
                stack.extend(sorted(children, reverse=True))
                continue
            if not stat.S_ISREG(st.st_mode) or (path == root and not system):
                result.skip("跳过非普通文件或无效目录")
                continue
            if len(result.items) >= MAX_FILES:
                result.skip("超过 500 个文件")
                break
            digest = fingerprint(path, st, remaining)
            remaining -= st.st_size
            result.items[str(path)] = digest
            result.rows.append(dict(name=path.name, path=str(path), size=st.st_size,
                                    mtime=int(st.st_mtime), sha=digest, kind=result.kind))
        except (OSError, ValueError) as exc:
            result.skip(str(exc) if isinstance(exc, ValueError) else "部分路径无法访问或已移动")
    return result


def registry_scopes(reg):
    """Read only the interpreter's registry view and do not keep raw value data."""
    for label, hive in (("HKCU", reg.HKEY_CURRENT_USER), ("HKLM", reg.HKEY_LOCAL_MACHINE)):
        for suffix in ("Run", "RunOnce"):
            subkey = "Software\\Microsoft\\Windows\\CurrentVersion\\" + suffix
            scope = Scope("startup", label + "\\" + subkey)
            opened = False
            try:
                with reg.OpenKey(hive, subkey, 0, reg.KEY_READ) as key:
                    opened = True
                    count = reg.QueryInfoKey(key)[1]
                    for index in range(count):
                        name, data, typ = reg.EnumValue(key, index)
                        digest = sha256(repr((typ, data)).encode("utf-8", "backslashreplace")).hexdigest()
                        name = name or "(默认)"
                        scope.items[scope.name + "\\" + name] = digest
                        scope.rows.append(dict(name=name, path=scope.name, sha=digest))
            except FileNotFoundError:
                if opened:
                    scope.skip("枚举期间注册表项已变化")
            except OSError:
                scope.skip("注册表读取不完整")
            yield scope


def endpoint(addr):
    if not addr:
        return "—"
    return f"[{addr.ip}]:{addr.port}" if ":" in addr.ip else f"{addr.ip}:{addr.port}"


class Collector:
    def __init__(self, roots):
        import psutil
        self.ps = psutil
        self.roots = roots
        self.hosts = (Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts"
                      if os.name == "nt" else Path("/etc/hosts"))
        self.port = None

    def read(self):
        ps = self.ps
        issues, processes, connections = [], [], []
        partial = 0
        errors = []
        try:
            ps.process_iter.cache_clear()
            for item in ps.process_iter(["pid", "ppid", "name", "exe", "memory_info", "create_time"]):
                info = item.info
                path = info["exe"] or ""
                if not path:
                    partial += 1
                processes.append(dict(pid=item.pid, ppid=info["ppid"], name=info["name"] or "未知进程",
                                      path=path, rss=getattr(info["memory_info"], "rss", None),
                                      born=info["create_time"], temp=temp_image(path)))
        except (ps.Error, OSError):
            errors.append("process")
            issues.append("进程列表读取不完整")
        by_pid = {p["pid"]: p for p in processes}
        try:
            for conn in ps.net_connections(kind="tcp"):
                if not conn.laddr or conn.status not in ("LISTEN", "ESTABLISHED"):
                    continue
                if self.port and (conn.pid == os.getpid() or (conn.raddr and
                        conn.raddr.ip == "127.0.0.1" and conn.raddr.port == self.port)):
                    continue
                proc = by_pid.get(conn.pid)
                connections.append(dict(pid=conn.pid, name=proc["name"] if proc else "未知进程",
                                        state=conn.status, local=endpoint(conn.laddr),
                                        local_ip=conn.laddr.ip, remote=endpoint(conn.raddr),
                                        remote_ip=conn.raddr.ip if conn.raddr else ""))
        except (ps.Error, OSError):
            errors.append("tcp")
            issues.append("TCP 连接读取不完整")
        volatile_ok = not issues
        scopes = [file_scope(root) for root in self.roots]
        scopes.append(file_scope(self.hosts, system=True))
        if os.name == "nt":
            import winreg
            scopes.extend(registry_scopes(winreg))
        for group in scopes:
            if group.issues:
                issues.append(group.name + " · " + "、".join(group.issues) + "，本轮不判断该范围内的删除")
        files = [row for group in scopes if group.kind != "startup" for row in group.rows]
        startups = [row for group in scopes if group.kind == "startup" for row in group.rows]
        try:
            # A manual HTTP refresh and the scheduled worker run on different threads.
            cpu = ps.cpu_percent(interval=.1)
            mem = ps.virtual_memory().percent
            disk = ps.disk_usage(Path.home().anchor).percent
            boot = int(ps.boot_time())
        except (ps.Error, OSError):
            cpu = mem = disk = boot = None
            issues.append("系统资源指标暂不可用")
        state = dict(at=int(time.time()), os=platform.system() + " " + platform.release(),
                     host=platform.node() or "本机", boot=boot, cpu=cpu, mem=mem, disk=disk,
                     partial=partial, issues=issues, readErrors=errors, procs=sorted(processes, key=lambda p: -(p["rss"] or 0)),
                     conns=sorted(connections, key=lambda c: (c["state"], c["name"], c["local"])),
                     files=files, startups=startups, windows=os.name == "nt")
        return state, scopes, volatile_ok
