"""User-confirmed reference digests, independent of the previous-scan baseline.

Never open a path supplied by the HTTP client. Every approved digest must match
a fresh server-side observation of a configured, non-system file.
"""
from pathlib import Path
import time
from .rules import alert


class Conflict(Exception):
    """The evidence changed since the user opened the confirmation dialog."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS reference_files (
    path TEXT PRIMARY KEY, scope TEXT NOT NULL, sha TEXT NOT NULL, observed TEXT,
    at INTEGER NOT NULL, rev INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reference_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, at INTEGER NOT NULL,
    operation TEXT NOT NULL, before_sha TEXT, after_sha TEXT
);
"""
MAX_PINNED = 100


def index_scopes(groups):
    return {s.name: s for s in groups if s.kind == "files"}


def observation(pin, scopes):
    group = scopes.get(pin["scope"])
    if group is None:
        return "outside", None
    current = group.items.get(pin["path"])
    if current is None:
        return ("unknown" if group.issues else "missing"), None
    return ("same" if pin["sha"] == current else "changed"), current


def list_pins(db, groups):
    scopes = index_scopes(groups)
    result = []
    for row in db.execute("SELECT * FROM reference_files ORDER BY rev DESC"):
        state, current = observation(row, scopes)
        result.append(dict(path=row["path"], name=Path(row["path"]).name, at=row["at"],
                           sha=row["sha"], rev=row["rev"], state=state, current=current))
    return result


def recent_actions(db):
    return [dict(row) for row in db.execute("""
        SELECT id, path, at, operation, before_sha, after_sha
          FROM reference_log ORDER BY id DESC LIMIT 500
    """)]


def update_reference(db, groups, data):
    path, operation = data.get("path"), data.get("operation")
    rev, digest = data.get("rev"), data.get("sha")
    if not isinstance(path, str) or not path or type(rev) is not int or rev < 0:
        raise ValueError("无效的文件标识或基准版本")
    if operation not in ("pin", "remove"):
        raise ValueError("基准操作无效")
    if operation == "pin" and (type(digest) is not str or len(digest) != 64):
        raise ValueError("请提供页面上已核对的 SHA-256")
    with db:
        old = db.execute("SELECT * FROM reference_files WHERE path=?", (path,)).fetchone()
        if (old["rev"] if old else 0) != rev:
            raise Conflict("基准已经变更，请重新打开文件详情")
        if operation == "remove":
            if not old:
                raise Conflict("该文件没有固定基准")
            digest = None
            action = "remove"
        else:
            scope = next((g.name for g in groups if g.kind == "files" and
                          g.items.get(path) == digest), None)
            if scope is None:
                raise Conflict("当前文件与确认时不一致，或文件不可读。请重新采集后核对")
            if old and old["sha"] == digest and old["scope"] == scope:
                raise Conflict("基准与当前摘要一致，无需重新设置")
            if not old and db.execute("SELECT COUNT(*) FROM reference_files").fetchone()[0] >= MAX_PINNED:
                raise ValueError(f"最多固定 {MAX_PINNED} 个文件")
            action = "replace" if old else "pin"
        now = int(time.time())
        log_id = db.execute("""
            INSERT INTO reference_log (path, at, operation, before_sha, after_sha)
            VALUES (?,?,?,?,?)
        """, (path, now, action, old["sha"] if old else None, digest)).lastrowid
        if action == "remove":
            db.execute("DELETE FROM reference_files WHERE path=?", (path,))
        else:
            db.execute("""
                INSERT OR REPLACE INTO reference_files (path,scope,sha,observed,at,rev)
                VALUES (?,?,?,?,?,?)
            """, (path, scope, digest, digest, now, log_id))
        db.execute("DELETE FROM reference_log WHERE id <= ?", (log_id - 500,))
    return log_id


def check_references(db, groups):
    """Called inside Store.record's transaction. No state transitions on incomplete reads."""
    scopes = index_scopes(groups)
    result = {}
    for row in db.execute("SELECT * FROM reference_files").fetchall():
        state, current = observation(row, scopes)
        if state in ("outside", "unknown") or row["observed"] == current:
            continue
        path = row["path"]
        db.execute("UPDATE reference_files SET observed=? WHERE path=?", (current, path))
        if state == "same":
            continue  # FIM-01 still records the change back to the reference digest.
        missing = state == "missing"
        result[path] = alert("FIM-03", Path(path).name, {
            "位置": path, "变化类型": "删除" if missing else "偏离基准", "基准摘要": row["sha"],
            "上次摘要": row["observed"] or "无", "本次摘要": current or "无",
            "基准版本": row["rev"]
        }, "基准文件缺失" if missing else "文件偏离固定基准")
    return result
