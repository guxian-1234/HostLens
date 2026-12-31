"""Opt-in, per-action Windows protection. Monitoring itself never initiates changes."""
import ipaddress
import secrets
import sqlite3
import threading
import time

from .windows_defense import DIRECTIONS, LABELS, PREFIX, RULE, WindowsDriver, public_ip

SCHEMA = """
CREATE TABLE IF NOT EXISTS defense_rules(
 name TEXT PRIMARY KEY, ip TEXT NOT NULL, direction TEXT NOT NULL, at INTEGER NOT NULL,
 UNIQUE(ip,direction));
CREATE TABLE IF NOT EXISTS defense_actions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, action TEXT NOT NULL,
 target TEXT NOT NULL, result TEXT NOT NULL);
"""
NOTICES = {
    "quick": "让 Microsoft Defender 执行快速扫描。它会按本机策略处置发现的威胁，可能隔离或删除文件。",
    "full": "让 Microsoft Defender 执行全盘扫描。可能耗时数小时并占用磁盘和 CPU。它会按本机策略处置威胁，可能隔离或删除文件。",
    "realtime": "在本机持续开启 Microsoft Defender 实时防护。系统可根据策略自动隔离或删除威胁。关闭 HostLens 后防护仍可运行。",
    "network": "为本机启用 Microsoft Defender 网络保护的阻止模式。它使用现有的云保护配置，并可能拦截正常软件访问。关闭 HostLens 后设置仍保留。",
}


class Defense:
    def __init__(self, db, lock, driver=None):
        self.db, self.lock = db, lock
        self.driver = driver or WindowsDriver()
        db.executescript(SCHEMA)
        with db:
            db.execute("UPDATE defense_actions SET result='unknown' WHERE result='pending'")
        self.busy = self.error = ""
        self.status = {}
        self.closed = False
        self.checked = self.observed = self.sample_at = 0
        self.last_read = self.last_open = -100.0
        self.ticket = self.worker = None
        self.peers = {}
        self.ids = {}

    def observe(self, state):
        """Called under the sampler lock. Never accept a destination from the API."""
        old, self.ids, self.peers = self.ids, {}, {}
        for c in state.get("conns", ()):
            c.pop("guardId", None)
            c.pop("guardReason", None)
        self.sample_at = state.get("at", 0)
        if not self.driver.available:
            return
        partial = bool({"tcp", "process"}.intersection(state.get("readErrors", ())))
        born = {}
        for p in state.get("procs", ()):
            pid = p.get("pid")
            born[pid] = p.get("born") if pid not in born else None
        local = {c.get("local_ip") for c in state.get("conns", ())}
        for c in state.get("conns", ()):
            pid = c.get("pid")
            addr = c.get("remote_ip")
            ip = public_ip(addr)
            if c.get("state") != "ESTABLISHED":
                c["guardReason"] = "listen"
            elif not ip:
                try:
                    parsed = ipaddress.ip_address(addr)
                    mapped = getattr(parsed, "ipv4_mapped", None)
                    loopback = (mapped or parsed).is_loopback
                except ValueError:
                    loopback = False
                c["guardReason"] = "loopback" if loopback else "nonpublic"
            elif ip in local:
                c["guardReason"] = "local"
            elif partial:
                c["guardReason"] = "partial"
            elif not pid or not born.get(pid):
                c["guardReason"] = "owner"
            if "guardReason" in c:
                continue
            key = (pid, born[pid], c.get("local"), c.get("remote"), ip)
            handle = old.get(key) or secrets.token_hex(16)
            self.peers[handle] = ip
            self.ids[key] = c["guardId"] = handle
        self.observed = time.monotonic()

    def view(self):
        with self.lock:
            data = dict(self.status)
            active = data.pop("active", None)
            rules = []
            for r in self.db.execute("SELECT * FROM defense_rules ORDER BY at DESC"):
                verify = None if active is None or data.get("firewall") is not True else (
                    active.get(r["name"]) == [r["ip"], r["direction"]])
                rules.append(dict(r, verified=verify))
            log = [dict(r) for r in self.db.execute(
                "SELECT * FROM defense_actions ORDER BY id DESC LIMIT 20")]
            return dict(available=self.driver.available, busy=self.busy, checked=self.checked,
                        status=data, error=self.error, rules=rules, log=log,
                        peersFresh=bool(self.peers) and time.monotonic()-self.observed <= 30)

    def _peer(self, handle):
        if not isinstance(handle, str) or len(handle) != 32:
            raise ValueError("请选择当前列表中的连接")
        ip = self.peers.get(handle)
        if not ip or time.monotonic()-self.observed > 30:
            raise ValueError("连接已变化或快照过期，请立即采集后重新选择公网 TCP 连接")
        return ip

    def _resolve(self, action, target):
        if (not isinstance(action,str) or action not in LABELS
                or not isinstance(target,str) or len(target)>64):
            raise ValueError("无效的防护操作")
        if action == "undo":
            r = self.db.execute("SELECT * FROM defense_rules WHERE name=?", (target,)).fetchone()
            if not r or not RULE.fullmatch(target) or not public_ip(r["ip"]) or r["direction"] not in DIRECTIONS:
                raise ValueError("只能撤销本项目保存的阻断规则")
            return dict(r)
        if action in DIRECTIONS:
            ip = self._peer(target)
            if self.db.execute("SELECT 1 FROM defense_rules WHERE ip=? AND direction=?",
                               (ip,action)).fetchone():
                raise ValueError("已有同方向规则记录，请到主动防护核对或撤销")
            if self.db.execute("SELECT COUNT(*) FROM defense_rules").fetchone()[0] >= 100:
                raise ValueError("已保存 100 条规则，请先复核旧规则")
            return dict(ip=ip, direction=action)
        if target:
            raise ValueError("扫描和防护设置不接收目标参数")
        if action == "network" and self.status.get("prereq") is not True:
            raise ValueError("请先刷新并确认 Defender 的实时、行为监视和云保护状态")
        return None

    def _plan(self, action, target):
        rule = self._resolve(action, target)
        summary = NOTICES.get(action)
        if rule:
            way = LABELS[rule["direction"]]
            if action == "undo":
                summary = f"撤销 {way} · {rule['ip']}。该规则将不再限制此地址，其他防火墙规则保留。"
            else:
                summary = (f"{way} · {rule['ip']}。这条 Windows 防火墙规则适用于本机所有应用、所有端口和网络配置，"
                           "可能影响正常访问。规则在重启后仍保留，可在主动防护中撤销。")
        token = secrets.token_hex(24)
        self.ticket = (token, time.monotonic()+60, action, target, rule, summary)
        return dict(ticket=token, summary=summary)

    def _apply(self, token):
        request, self.ticket = self.ticket, None
        if not request or request[0] != token or time.monotonic() >= request[1]:
            raise ValueError("确认已失效，请重新选择操作")
        _, _, action, target, rule, summary = request
        if rule != self._resolve(action, target):
            raise ValueError("操作对象已经变化")
        with self.db:
            description = (LABELS[rule["direction"]] + " · " + rule["ip"]) if rule else ""
            row_id = self.db.execute(
                "INSERT INTO defense_actions(at,action,target,result) VALUES(?,?,?,'pending')",
                (int(time.time()),action,description)).lastrowid
            self.db.execute("DELETE FROM defense_actions WHERE id<=?", (row_id-100,))
        self._start(action, target, rule, summary, row_id)

    def handle(self, data):
        with self.lock:
            if self.closed or not self.driver.available:
                raise ValueError("此功能仅适用于使用 64 位 Python 的 Windows 本机版")
            # Preview only checks a recent server-side observation. It cannot mint
            # a confirmation ticket, alter an existing plan, or call a native driver.
            if set(data) == {"op", "target"} and data["op"] == "preview":
                return {"ip": self._peer(data["target"]), "at": self.sample_at}
            if self.busy:
                raise ValueError("正在执行防护任务，请稍后再试")
            now = time.monotonic()
            if data == {"op":"refresh"}:
                if now-self.last_read >= 3:
                    self._start("refresh")
            elif data == {"op":"security"}:
                if now-self.last_open < 3:
                    raise ValueError("请稍后再试")
                self.last_open = now
                self.driver.security()
            elif set(data) == {"op","action","target"} and data["op"]=="plan":
                return self._plan(data["action"], data["target"])
            elif set(data) == {"op","ticket"} and data["op"]=="apply":
                self._apply(data["ticket"])
            else:
                raise ValueError("无效的防护请求")
            return {"ok":True}

    def _start(self, action, *args):
        self.busy = action
        self.worker = threading.Thread(target=self._run, args=(action,*args),
                                       name="HostLens defense", daemon=True)
        try:
            self.worker.start()
        except Exception:
            self.busy = ""
            if args:
                with self.db:
                    self.db.execute("UPDATE defense_actions SET result='failed' WHERE id=?", (args[-1],))
            raise

    def _execute(self, action, target, rule, summary):
        if not self.driver.approve(summary):
            return "cancelled"
        with self.lock:
            if self.closed:
                return "cancelled"
            try:
                if rule != self._resolve(action, target):
                    return "stale"
            except ValueError:
                return "stale"
            if action in DIRECTIONS:
                # Save the exact name before UAC, including if the UI exits mid-change.
                rule["name"] = PREFIX + secrets.token_hex(16)
                with self.db:
                    self.db.execute("INSERT INTO defense_rules VALUES(?,?,?,?)",
                                    (rule["name"],rule["ip"],action,int(time.time())))
        return self.driver.execute(action, rule)

    def _run(self, action, target=None, rule=None, summary=None, row_id=None):
        # No sampler lock while waiting for the local user, UAC, scan or status query.
        try:
            if action != "refresh":
                try:
                    result = self._execute(action, target, rule, summary)
                except Exception:
                    result = "unknown"
                with self.lock:
                    if self.closed:
                        return
                    with self.db:
                        if ((action=="undo" and result in ("removed","absent")) or
                            (action in DIRECTIONS and "name" in rule and result in
                             ("cancelled","unavailable","module","policy","changed","stale"))):
                            self.db.execute("DELETE FROM defense_rules WHERE name=?", (rule["name"],))
                        self.db.execute("UPDATE defense_actions SET result=? WHERE id=?", (result,row_id))
            try:
                data, error = self.driver.read(), ""
            except Exception:
                data, error = {}, "无法读取系统防护状态。请检查 Windows 安全中心和系统管理策略。"
            with self.lock:
                self.status, self.error = data, error
                self.checked = int(time.time())
                self.last_read = time.monotonic()
        except sqlite3.Error:
            with self.lock:
                self.error = "操作记录保存失败，请在系统中核实实际状态。"
                self.status = {}
                self.checked = 0
        finally:
            with self.lock:
                self.busy = ""
