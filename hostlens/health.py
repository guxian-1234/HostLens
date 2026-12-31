"""Bounded sampling diagnostics. Store counts and categorical states, never host identity."""
from contextlib import closing
import sqlite3

CHANNELS = ("process", "tcp", "files", "hosts", "startup", "audit")
# Larger numbers take precedence in a bucket. No observations is a separate state.
STATES = ("empty", "unsupported", "off", "ok", "limited", "failed")
KEEP = 1440
SCHEMA = """
CREATE TABLE IF NOT EXISTS sample_minutes (
    minute INTEGER PRIMARY KEY,
    attempts INTEGER NOT NULL, failures INTEGER NOT NULL,
    constrained INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, peak_ms INTEGER NOT NULL,
    process INTEGER NOT NULL, tcp INTEGER NOT NULL, files INTEGER NOT NULL,
    hosts INTEGER NOT NULL, startup INTEGER NOT NULL, audit INTEGER NOT NULL
);
"""
_UPSERT = """
INSERT INTO sample_minutes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(minute) DO UPDATE SET
  attempts=attempts+1, failures=failures+excluded.failures,
  constrained=constrained+excluded.constrained, elapsed_ms=elapsed_ms+excluded.elapsed_ms,
  peak_ms=max(peak_ms,excluded.peak_ms),
""" + ", ".join(f"{k}=max({k},excluded.{k})" for k in CHANNELS)


def classify(state, scopes, valid):
    """Represent the last known audit poll, not a new Security query on every sample."""
    def scope_state(kind, absent):
        groups = [g for g in scopes if g.kind == kind]
        if not groups:
            return absent
        return "limited" if any(g.issues for g in groups) else "ok"

    errors = state.get("readErrors", ())
    # A missing process inventory prevents reliable association for both volatile rules.
    proc = "failed" if "process" in errors else "limited" if state.get("partial") or not valid else "ok"
    tcp = "failed" if "tcp" in errors else "limited" if not valid else "ok"
    audit_code = state.get("audit", {}).get("code", "waiting")
    audit = {"ok": "ok", "off": "off", "unsupported": "unsupported",
             "partial": "limited", "waiting": "limited"}.get(audit_code, "failed")
    return dict(process=proc, tcp=tcp, files=scope_state("files", "off"),
                hosts=scope_state("hosts", "limited"),
                startup=scope_state("startup", "limited") if state.get("windows") else "unsupported",
                audit=audit)


def add(db, at, status, elapsed, failed=False):
    """Caller owns the transaction. Never silently fill buckets during downtime."""
    minute = at // 60
    constrained = int(not failed and any(s in ("limited", "failed") for s in status.values()))
    db.execute(_UPSERT, (minute, 1, int(failed), constrained, elapsed, elapsed,
                         *(STATES.index(status[k]) for k in CHANNELS)))
    db.execute("DELETE FROM sample_minutes WHERE minute<=?", (minute - KEEP,))
    # Also bound accumulated data if the system clock moved backwards.
    db.execute("""DELETE FROM sample_minutes WHERE minute IN
                  (SELECT minute FROM sample_minutes ORDER BY minute DESC LIMIT -1 OFFSET ?)""", (KEEP,))


def failed_channels(windows, audit_enabled, watching):
    return dict(process="failed", tcp="failed", files="failed" if watching else "off",
                hosts="failed", startup="failed" if windows else "unsupported",
                audit=("failed" if audit_enabled else "off") if windows else "unsupported")


def series(db, now, hours):
    if type(hours) is not int or hours not in (1, 24):
        raise ValueError("仅支持最近 60 个分钟段或 24 个小时段")
    width, size = (1, 60) if hours == 1 else (60, 24)
    last = now // 60
    first = last // width * width - (size - 1) * width
    items = [dict(at=(first + i * width) * 60, attempts=0, failures=0,
                  constrained=0, peak=0, codes=[0] * len(CHANNELS)) for i in range(size)]
    elapsed = 0
    for row in db.execute("SELECT * FROM sample_minutes WHERE minute BETWEEN ? AND ?", (first, last)):
        b = items[(row["minute"] - first) // width]
        for key in ("attempts", "failures", "constrained"):
            b[key] += row[key]
        elapsed += row["elapsed_ms"]
        b["peak"] = max(b["peak"], row["peak_ms"])
        b["codes"] = [max(old, row[k]) for k, old in zip(CHANNELS, b["codes"])]
    attempts = sum(b["attempts"] for b in items)
    for b in items:
        b["status"] = {k: STATES[c] for k, c in zip(CHANNELS, b.pop("codes"))}
    return dict(at=now, hours=hours, slots=items, attempts=attempts,
                failures=sum(b["failures"] for b in items),
                constrained=sum(b["constrained"] for b in items),
                occupied=sum(b["attempts"] > 0 for b in items),
                mean=round(elapsed / attempts, 1) if attempts else None,
                peak=max(b["peak"] for b in items) if attempts else None)


def fixture(now):
    """Synthetic status history for the public HTML. No readers or user data."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.executescript(SCHEMA)
        for age in range(1439, -1, -1):
            if 18 <= age <= 20 or 440 <= age <= 570:
                continue
            status = dict.fromkeys(CHANNELS, "ok")
            if 32 <= age <= 38 or 180 <= age <= 197:
                status["files"] = "limited"
            if age in (8, 9, 10, 1000):
                status["audit"] = "failed"
            if 100 <= age <= 135:
                status["process"] = "limited"
            failed = age == 49
            if failed:
                status = dict.fromkeys(CHANNELS, "failed")
            add(db, now - 60 * age, status, 365 if failed else 86 + age * 13 % 46, failed)
        return {str(h): series(db, now, h) for h in (1, 24)}
