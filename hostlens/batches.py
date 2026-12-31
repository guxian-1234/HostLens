"""Keep lightweight, transaction-bound links from a folder scan to its alerts.

An open alert can be hit in multiple scans. The link, not the event timestamp,
identifies the originating scan. No file body or second copy of evidence is stored.
"""
from collections import defaultdict

MAX_AGE = 7 * 86400
MAX_BATCHES = 100
MAX_LINKS = 5000
SCHEMA = """
CREATE TABLE IF NOT EXISTS folder_quality (
    scope TEXT PRIMARY KEY, complete INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS file_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL, scope TEXT NOT NULL,
    complete INTEGER NOT NULL, previous_complete INTEGER NOT NULL,
    expected INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS file_links (
    batch_id INTEGER NOT NULL REFERENCES file_batches(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY (batch_id, event_id)
);
CREATE INDEX IF NOT EXISTS by_file_event ON file_links(event_id);
"""


class Tracker:
    """Ephemeral grouping for a single Store.record transaction."""

    def __init__(self):
        self.quality = {}
        self.groups = defaultdict(list)

    def observe(self, db, group):
        row = db.execute("SELECT complete FROM folder_quality WHERE scope=?", (group.name,)).fetchone()
        # Old snapshots have no completeness marker. Wait one scan before correlating.
        previous, complete = bool(row and row[0]), not group.issues
        self.quality[group.name] = complete, previous
        if row is None or complete != previous:
            db.execute("INSERT OR REPLACE INTO folder_quality VALUES (?,?)", (group.name, complete))
        return previous

    def attach(self, scope, events):
        self.groups[scope].extend(events)

    def attach_pins(self, db, deviations):
        for path, scope in db.execute("SELECT path,scope FROM reference_files"):
            if path in deviations:
                self.groups[scope].append(deviations[path])

    def persist(self, db, inserted, now):
        # Match the exact in-memory objects after disabled rules and superseded
        # per-file alerts have been removed. Never use pathname prefix matches.
        ids = {id(event): number for number, event in inserted}
        for scope, events in self.groups.items():
            linked = sorted({ids[id(event)] for event in events if id(event) in ids})
            if linked:
                batch = db.execute("""INSERT INTO file_batches
                    (at,scope,complete,previous_complete,expected) VALUES (?,?,?,?,?)""",
                    (now, scope, *self.quality[scope], len(linked))).lastrowid
                db.executemany("INSERT INTO file_links VALUES (?,?)", ((batch, i) for i in linked))


def prune(db, now):
    db.execute("""DELETE FROM file_batches WHERE at < ?
                  OR NOT EXISTS (SELECT 1 FROM file_links WHERE batch_id=file_batches.id)""",
               (now - MAX_AGE,))
    # Drop whole older batches. Never truncate a batch just to fit the link budget.
    rows = db.execute("""SELECT batch_id,count(*) FROM file_links
                         GROUP BY batch_id ORDER BY batch_id DESC""")
    total = 0
    for index, (key, count) in enumerate(rows):
        total += count
        if index >= MAX_BATCHES or total > MAX_LINKS:
            rows.close()
            db.execute("DELETE FROM file_batches WHERE id<=?", (key,))
            break


def recent(db):
    by_id = defaultdict(list)
    for batch, event in db.execute("SELECT batch_id,event_id FROM file_links ORDER BY batch_id,event_id DESC"):
        by_id[batch].append(event)
    return [dict(id=r["id"], at=r["at"], scope=r["scope"], complete=bool(r["complete"]),
                 previousComplete=bool(r["previous_complete"]), expected=r["expected"],
                 ids=by_id[r["id"]])
            for r in db.execute("SELECT * FROM file_batches ORDER BY id DESC")]
