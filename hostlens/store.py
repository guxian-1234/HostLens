"""SQLite persistence. Commit a new baseline together with the events it caused."""
import json
import sqlite3
import time

from .rules import diff, stage_observations
from . import pins, audit, scenes, batches, health
from .pins import Conflict


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS baseline (
                kind TEXT, scope TEXT, content TEXT, PRIMARY KEY(kind, scope)
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                first INTEGER NOT NULL, at INTEGER NOT NULL, payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open', hits INTEGER NOT NULL DEFAULT 1,
                rev INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS event_time ON events(at DESC);
            CREATE TABLE IF NOT EXISTS review (
                id INTEGER PRIMARY KEY,
                event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                at INTEGER NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL
            );
        """)
        self.db.executescript(pins.SCHEMA)
        self.db.executescript(audit.SCHEMA)
        self.db.executescript(scenes.SCHEMA)
        self.db.executescript(batches.SCHEMA)
        self.db.executescript(health.SCHEMA)
        self.health_changes = 0
        self.last_signals = {}

    def _insert(self, event, now):
        payload = json.dumps(event, sort_keys=True)
        # Merge identical OPEN evidence only. A reviewed event remains immutable on recurrence.
        match = self.db.execute("""
            SELECT id FROM events
            WHERE at BETWEEN ? AND ? AND status='open' AND payload=?
            ORDER BY id DESC LIMIT 1
        """, (now - 60, now, payload)).fetchone()
        if match:
            self.db.execute("UPDATE events SET hits=hits+1, at=?, rev=rev+1 WHERE id=?", (now, match[0]))
            return match[0]
        cur = self.db.execute("INSERT INTO events(first,at,payload) VALUES(?,?,?)", (now, now, payload))
        return cur.lastrowid

    def record_health(self, at, status, elapsed, failed=False):
        # Diagnostics are read on demand. Their own writes must not expire the
        # UI history token or force all alert payloads over the wire every poll.
        before = self.db.total_changes
        try:
            health.add(self.db, at, status, elapsed, failed)
        finally:
            self.health_changes += self.db.total_changes - before

    def record(self, state, groups, volatile_ok, config, audit_rows=None, *, timing=None):
        events, pending = stage_observations(state, volatile_ok, self.last_signals)
        disabled = config["disabled_rules"]
        changes = batches.Tracker()
        with self.db:
            for group in groups:
                key = (group.kind, group.name)
                row = self.db.execute("SELECT content FROM baseline WHERE kind=? AND scope=?", key).fetchone()
                old = json.loads(row[0]) if row else None
                previous_complete = False
                if group.kind == "files":
                    previous_complete = changes.observe(self.db, group)
                if old is None and group.issues and not group.items:
                    continue
                found = diff(*key, old, group.items, not group.issues, config["burst_threshold"],
                             previous_complete=previous_complete, disabled=disabled)
                if group.kind == "files":
                    changes.attach(group.name, found)
                events.extend(found)
                new = {**(old or {}), **group.items} if group.issues else group.items
                if new != old:
                    self.db.execute("INSERT OR REPLACE INTO baseline VALUES(?,?,?)",
                                    (*key, json.dumps(new)))
            deviations = pins.check_references(self.db, groups)
            if deviations and "FIM-03" not in disabled:
                # Prefer the fixed reference over the routine per-file alert, but preserve
                # directory-level burst detection and the previous digest in the evidence.
                events = [e for e in events if e["rule"] != "FIM-01" or
                          e["evidence"]["位置"] not in deviations]
                changes.attach_pins(self.db, deviations)
                events.extend(deviations.values())
            emitted = [e for e in events if e["rule"] not in disabled]
            audit_hits = audit.ingest(self.db, audit_rows or [], state["at"], disabled,
                                      config.get("login_threshold",audit.THRESHOLD))
            audit.prune(self.db, state["at"])
            for ts, event in audit_hits:
                self._insert(event, ts)
            inserted = [(self._insert(event,state["at"]),event) for event in emitted]
            changes.persist(self.db, inserted, state["at"])
            if volatile_ok and not state.get("readErrors") and config.get("capture_scenes",False):
                scenes.capture(self.db,state,inserted)
            self.db.execute("""DELETE FROM events WHERE status!='open' AND id IN
                (SELECT id FROM events WHERE status!='open' ORDER BY at DESC, id DESC LIMIT -1 OFFSET 1000)""")
            scenes.prune(self.db, state["at"])
            batches.prune(self.db, state["at"])
            if timing is not None:
                self.record_health(state["at"], state["health"], timing)
        self.last_signals = pending
        return len(emitted) + len(audit_hits)

    def review(self, event_id, rev, status, note):
        self.review_many([{"id":event_id, "rev":rev}], status, note)

    def review_many(self, items, status, note):
        """All updates and their notes succeed together or none do."""
        if (not isinstance(items, list) or not 1 <= len(items) <= 30 or
                status not in ("open", "closed", "false") or
                not isinstance(note, str) or len(note) > 300):
            raise ValueError("一次复核 1 到 30 条告警，备注限 300 字")
        seen = set()
        for item in items:
            if not isinstance(item, dict) or any(type(item.get(k)) is not int or
                    not 0 < item[k] < 2**63 for k in ("id","rev")) or item["id"] in seen:
                raise ValueError("无效或重复的告警版本")
            seen.add(item["id"])
        now = int(time.time())
        with self.db:
            for item in items:
                cursor = self.db.execute("""
                    UPDATE events SET status=?,rev=rev+1 WHERE id=? AND rev=? AND status!=?
                """, (status, item["id"], item["rev"], status))
                if not cursor.rowcount:
                    raise Conflict("记录已更新或不存在，本次复核未保存。请刷新后重试")
                self.db.execute("INSERT INTO review(event_id,at,status,note) VALUES(?,?,?,?)",
                                (item["id"], now, status, note.strip()))

    def events(self):
        log = {}
        for row in self.db.execute("SELECT * FROM review ORDER BY id DESC"):
            log.setdefault(row["event_id"], []).append(
                dict(at=row["at"], status=row["status"], note=row["note"]))
        frame_counts = dict(self.db.execute("SELECT event_id,count(*) FROM scene_links GROUP BY event_id"))
        result = []
        for row in self.db.execute("SELECT * FROM events ORDER BY at DESC, id DESC"):
            item = dict(row)
            item.update(json.loads(item.pop("payload")))
            item["history"] = log.get(item["id"], [])
            if item["id"] in frame_counts:
                item["sceneCount"] = frame_counts[item["id"]]
            result.append(item)
        return result

    def close(self):
        self.db.close()
