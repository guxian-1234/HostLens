"""Small process observations, captured atomically with alerts. Never read the OS here."""
from collections import defaultdict
import json
import math

MAX_SCENES = 300
KEEP_SECONDS = 7 * 86400
MAX_ANCESTORS, MAX_CHILDREN, MAX_TCP = 3, 6, 12
MAX_EVENTS, PAGE = 200, 60
CODES = frozenset(("PROC-01", "NET-01", "COR-01"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS scenes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scene_time ON scenes(at DESC,id DESC);
CREATE TABLE IF NOT EXISTS scene_links (
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    scene_id INTEGER NOT NULL REFERENCES scenes(id) ON DELETE CASCADE,
    PRIMARY KEY(event_id,scene_id)
);
CREATE INDEX IF NOT EXISTS scene_owner ON scene_links(scene_id);
"""


def _valid_time(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _node(p):
    # Only the alert itself holds the executable path. No argv, env, user or working directory.
    return {"pid": p["pid"], "name": str(p["name"])[:160], "born": p["born"],
            "rss": p.get("rss")}


def _lineage(p, index):
    parent_chain = []
    visited = {p["pid"]}
    while len(parent_chain) < MAX_ANCESTORS:
        parent = index.get(p["ppid"])
        if not parent or not _valid_time(parent["born"]) or parent["born"] > p["born"]:
            break
        if parent["pid"] in visited:
            return [], False
        visited.add(parent["pid"])
        parent_chain.append(_node(parent))
        p = parent
    return parent_chain[::-1], True


def capture(db, state, emitted):
    """One frame per eligible process per sample, even if multiple rules fire."""
    pending = defaultdict(list)
    for event_id, event in emitted:
        if event["rule"] not in CODES:
            continue
        v = event["evidence"]
        pid, born, path = v.get("PID"), v.get("进程启动时间"), v.get("进程路径")
        if type(pid) is int and _valid_time(born) and path:
            pending[(pid,born,path)].append((event_id, v))
    if not pending:
        return
    index, children, sockets = {}, defaultdict(list), defaultdict(list)
    for p in state["procs"]:
        index[p["pid"]] = p if p["pid"] not in index else None
        children[p["ppid"]].append(p)
    for row in state["conns"]:
        if row["state"] in ("LISTEN", "ESTABLISHED"):
            sockets[row["pid"]].append(row)
    for (pid,born,path), hits in pending.items():
        proc = index.get(pid)
        if not proc or proc["born"] != born or proc["path"] != path:
            continue
        ancestors, valid = _lineage(proc, index)
        seen = {pid, *(a["pid"] for a in ancestors)}
        kids = [kid for kid in children[pid] if valid and kid["pid"] not in seen
                and index[kid["pid"]] and _valid_time(kid["born"]) and born <= kid["born"]]
        kids.sort(key=lambda kid:(kid["born"],kid["pid"]))
        listeners = {v.get("监听地址") for _,v in hits if v.get("监听地址")}
        peers = {v.get("远端地址") for _,v in hits if v.get("远端地址")}

        def order(row):
            match = row.get("local") in listeners or row.get("remote") in peers
            return (not match, row["state"], row.get("local",""), row.get("remote",""))

        tcp = sorted(sockets[pid], key=order)
        body = dict(process=_node(proc), ancestors=ancestors,
                    children=[_node(kid) for kid in kids[:MAX_CHILDREN]], childCount=len(kids),
                    connections=[dict(state=c["state"], local=str(c.get("local") or "—")[:128],
                                      remote=str(c.get("remote") or "—")[:128])
                                 for c in tcp[:MAX_TCP]], tcpCount=len(tcp))
        cur = db.execute("INSERT INTO scenes(at,body) VALUES(?,?)",
                         (state["at"], json.dumps(body, separators=(",",":"))))
        db.executemany("INSERT INTO scene_links(event_id,scene_id) VALUES(?,?)",
                       [(eid, cur.lastrowid) for eid,_ in hits])


def prune(db, now):
    db.execute("""DELETE FROM scenes WHERE at < ? OR NOT EXISTS
        (SELECT 1 FROM scene_links WHERE scene_id=scenes.id)""", (now-KEEP_SECONDS,))
    db.execute("""DELETE FROM scenes WHERE id IN
       (SELECT id FROM scenes ORDER BY at DESC,id DESC LIMIT -1 OFFSET ?)""", (MAX_SCENES,))


def read(db, ids):
    """Read only the requested alert links. Paths and SQL identifiers are never user inputs."""
    if (not isinstance(ids,list) or not 1 <= len(ids) <= MAX_EVENTS or
            any(type(i) is not int or not 0 < i < 2**63 for i in ids) or len(set(ids)) != len(ids)):
        raise ValueError("请提供 1 到 200 个不重复的告警编号")
    marks = ",".join("?" for _ in ids)
    refs = defaultdict(list)
    for r in db.execute(f"SELECT event_id,scene_id FROM scene_links WHERE event_id IN ({marks})", ids):
        refs[r["scene_id"]].append(r["event_id"])
    if not refs:
        return dict(frames=[], total=0)
    wanted = ",".join("?" for _ in refs)
    rows = db.execute(f"""SELECT id,at,body FROM scenes WHERE id IN ({wanted})
        ORDER BY at DESC,id DESC LIMIT ?""", [*refs,PAGE]).fetchall()
    return dict(total=len(refs), frames=[
        dict(id=r["id"], at=r["at"], eventIds=sorted(refs[r["id"]]), **json.loads(r["body"]))
        for r in reversed(rows)])
