"""Bounded, read-only Windows Security log collection and private event projection.

Only the fixed query below can reach wevtutil. Neither XML nor raw account or
network identifiers are forwarded to the UI or written to the event tables.
"""
from collections import defaultdict, deque
from datetime import datetime
import hmac
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from xml.etree import ElementTree as ET

from .rules import alert

IDS = {4625:"登录失败", 4720:"创建账户", 4732:"管理员组新增成员", 1102:"安全日志已清空"}
RULE_IDS = {4625:"WIN-01", 4720:"WIN-02", 4732:"WIN-03", 1102:"WIN-04"}
ADMIN_GROUP = "S-1-5-32-544"
WINDOW, THRESHOLD, LOOKBACK, LIMIT = 300, 5, 900, 256
QUERY = ("*[System[(EventID=4625 or EventID=4720 or EventID=4732 or EventID=1102)"
         " and TimeCreated[timediff(@SystemTime) <= 900000]]]")
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_local (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1), secret BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    uid TEXT PRIMARY KEY, at INTEGER NOT NULL, record INTEGER NOT NULL, eid INTEGER NOT NULL,
    subject TEXT NOT NULL, source TEXT NOT NULL, logon TEXT NOT NULL,
    signaled INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS audit_by_time ON audit_events(at DESC,record DESC);
CREATE INDEX IF NOT EXISTS audit_failures ON audit_events(eid,subject,source,logon,at);
"""


def local_key(db):
    row = db.execute("SELECT secret FROM audit_local WHERE singleton=1").fetchone()
    if row:
        return row[0]
    key = secrets.token_bytes(32)
    with db:
        db.execute("INSERT INTO audit_local VALUES(1,?)", (key,))
    return key


def alias(key, kind, raw):
    if not raw or raw in ("-", "S-1-0-0"):
        return ""
    tag = hmac.digest(key, (kind + "\0" + raw.casefold()).encode("utf-8"), "sha256").hex()[:12]
    return kind + "-" + tag


def parse_time(raw):
    # Python 3.10 accepts at most six fractional digits. Event ordering also uses record ID.
    cleaned = re.sub(r"\.\d+(?=Z|[+-]\d\d:\d\d$)", "", raw)
    dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("missing time zone")
    return int(dt.timestamp())


def project(node, key):
    sys = node.find("{*}System")
    if sys is None or sys.findtext("{*}Channel") != "Security":
        raise ValueError("invalid channel")
    eid = int(sys.findtext("{*}EventID", "0"))
    if eid not in IDS:
        return None
    provider = sys.find("{*}Provider")
    expected = "Microsoft-Windows-Eventlog" if eid == 1102 else "Microsoft-Windows-Security-Auditing"
    if provider is None or provider.get("Name", "").casefold() != expected.casefold():
        raise ValueError("invalid provider")
    created = sys.find("{*}TimeCreated")
    if created is None:
        raise ValueError("missing timestamp")
    at = parse_time(created.get("SystemTime", ""))
    record = int(sys.findtext("{*}EventRecordID", "0"))
    if not 0 < record < 2**63:
        raise ValueError("invalid record")
    fields = {d.get("Name"): (d.text or "").strip() for d in node.findall("./{*}EventData/{*}Data")}
    uid = f"{eid}-{record}-{at}"
    subject = source = logon = ""
    if eid == 4625:
        account = fields.get("TargetUserName", "")
        if account not in ("", "-"):
            subject = alias(key, "账号", fields.get("TargetDomainName", "") + "\\" + account)
        source = alias(key, "来源", fields.get("IpAddress", ""))
        method = fields.get("LogonType", "")
        logon = method if re.fullmatch(r"[0-9]{1,3}", method) else ""
    if eid == 4720:
        subject = alias(key, "身份", fields.get("TargetSid", ""))
    if eid == 4732:
        if fields.get("TargetSid") != ADMIN_GROUP:
            return None
        subject = alias(key, "身份", fields.get("MemberSid", ""))
    return dict(uid=uid, at=at, record=record, eid=eid, subject=subject, source=source, logon=logon)


def parse_xml(data, key):
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("oversized response")
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):
        text = data.decode("utf-16")
    elif b"\0" in data[:32]:
        text = data.decode("utf-16-le")
    else:
        text = data.decode("utf-8-sig")
    if not text.strip():
        return [], 0
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("unexpected declaration")
    root = ET.fromstring(text.strip())
    if root.tag.rsplit("}",1)[-1] != "Events":
        raise ValueError("invalid event container")
    rows, skipped = [], 0
    children = root.findall("{*}Event")
    for node in children[:LIMIT]:
        try:
            row = project(node, key)
            if row:
                rows.append(row)
        except (ValueError, TypeError, OverflowError, OSError):
            skipped += 1
    return rows, skipped + max(0, len(children) - LIMIT)


def read_security():
    import ctypes
    location = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(location, len(location))
    if not 0 < n < len(location):
        raise OSError("system directory unavailable")
    executable = str(Path(location.value) / "wevtutil.exe")
    command = [executable, "qe", "Security", "/q:"+QUERY, "/rd:true", "/c:"+str(LIMIT+1),
               "/f:xml", "/e:Events", "/uni:true"]
    proc = subprocess.run(command, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
    if proc.returncode & 0xffffffff in (5, 0x80070005):
        raise PermissionError("not authorized")
    if proc.returncode:
        raise OSError("query failed")
    return proc.stdout


class SecurityReader:
    def __init__(self, enabled, key, *, windows=None, read=read_security):
        self.active = os.name == "nt" if windows is None else windows
        self.enabled, self.key, self.read, self.next = enabled, key, read, 0
        if not self.active:
            self.status = dict(code="unsupported", message="当前系统不提供 Windows 安全日志。")
        elif not enabled:
            self.status = dict(code="off", message="已关闭安全日志读取，可在本地设置中启用。")
        else:
            self.status = dict(code="waiting", message="等待首次读取。")

    def poll(self):
        if not self.active or not self.enabled or time.monotonic() < self.next:
            return None
        now = int(time.time())
        last = self.status.get("success")
        try:
            rows, skipped = parse_xml(self.read(), self.key)
        except PermissionError:
            code, message = "denied", "当前账户没有读取 Security 日志的权限。其余采集仍在运行。"
        except subprocess.TimeoutExpired:
            code, message = "timeout", "安全日志查询超时，稍后自动重试。"
        except (ValueError, ET.ParseError, OSError, subprocess.SubprocessError):
            code, message = "error", "无法读取或解析安全日志，保留上次成功读取的记录。"
        else:
            self.next = time.monotonic()+30
            message = ("返回量达到上限或存在无法解析的记录，本次结果可能不完整。"
                       if skipped else "只读查询正常，记录范围取决于本机审计配置。")
            self.status = dict(code="partial" if skipped else "ok", message=message,
                               checked=now, success=now, count=len(rows))
            return rows
        self.status = dict(code=code, message=message, checked=now, success=last)
        self.next = time.monotonic()+60
        return None


def failure_windows(db, group, added, threshold):
    """Reconsider only windows containing a new row, including late arrivals.

    Sort by event time and record number, not arrival order. A prior alert in
    either direction within one window suppresses a second, backdated alert.
    """
    first, last = min(added.values()), max(added.values())
    rows = db.execute("""
        SELECT uid, at, record, signaled FROM audit_events
        WHERE eid=4625 AND subject=? AND source=? AND logon=? AND at BETWEEN ? AND ?
        ORDER BY at, record
    """, (*group, first-WINDOW, last+2*WINDOW)).fetchall()
    alerts = deque(r["at"] for r in rows if r["signaled"])
    window = deque()
    fresh = 0
    latest = None
    for r in rows:
        at = r["at"]
        if at > last+WINDOW:
            break
        while window and window[0]["at"] < at-WINDOW:
            fresh -= int(window.popleft()["uid"] in added)
        window.append(r)
        fresh += int(r["uid"] in added)
        if not fresh or len(window) < threshold:
            continue
        while alerts and alerts[0] < at-WINDOW:
            alerts.popleft()
        if (latest is not None and latest >= at-WINDOW) or (alerts and alerts[0] <= at+WINDOW):
            continue
        latest = at
        yield r, list(window)


def ingest(db, rows, now, disabled=(), threshold=THRESHOLD):
    """Called in the alert transaction. Only fresh observations can trigger a rule."""
    raised = []
    changed = defaultdict(dict)
    for r in sorted(rows, key=lambda item: (item["at"], item["record"])):
        if r["at"] < now-LOOKBACK-5 or r["at"] > now+5:
            continue
        fresh = db.execute("""
          INSERT OR IGNORE INTO audit_events(uid,at,record,eid,subject,source,logon)
          VALUES(:uid,:at,:record,:eid,:subject,:source,:logon)
        """, r)
        if not fresh.rowcount:
            continue
        eid, subject = r["eid"], r["subject"]
        rule = RULE_IDS[eid]
        if rule in disabled:
            continue
        if eid == 4625:
            if subject:
                changed[subject, r["source"], r["logon"]][r["uid"]] = r["at"]
            continue
        evidence = {"事件 ID": eid, "记录编号": r["record"], "日志时间": r["at"]}
        if subject:
            evidence["对象代号"] = subject
        if eid == 4732:
            evidence["目标组"] = "Administrators"
        db.execute("UPDATE audit_events SET signaled=1 WHERE uid=?", (r["uid"],))
        raised.append((r["at"], alert(rule, subject or ("Security · #"+str(r["record"])), evidence)))

    for group, added in changed.items():
        subject, source, logon = group
        for r, window in failure_windows(db, group, added, threshold):
            evidence = {"事件 ID": 4625, "记录编号": r["record"], "日志时间": r["at"],
                        "对象代号": subject, "来源代号": source or "未提供", "登录类型": logon or "未知",
                        "窗口秒数": WINDOW, "失败次数": len(window), "触发阈值": threshold,
                        "窗口起点": window[0]["at"],
                        "近期记录": "、".join(str(row["record"]) for row in window[-10:])}
            if r["uid"] not in added:
                evidence["补录说明"] = "迟到的记录补齐了这个窗口，时间按触发记录显示"
            db.execute("UPDATE audit_events SET signaled=1 WHERE uid=?", (r["uid"],))
            raised.append((r["at"], alert("WIN-01", subject, evidence)))
    return sorted(raised, key=lambda x: (x[0], x[1]["evidence"]["记录编号"]))


def prune(db, now):
    db.execute("DELETE FROM audit_events WHERE at < ?", (now-86400,))
    db.execute("""DELETE FROM audit_events WHERE uid IN
        (SELECT uid FROM audit_events ORDER BY at DESC,record DESC LIMIT -1 OFFSET 2000)""")


def recent(db):
    return [dict(row) for row in db.execute(
        "SELECT * FROM audit_events ORDER BY at DESC,record DESC LIMIT 200") ]
