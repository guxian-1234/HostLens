"""Run a deterministic, isolated replay. No Security log or live database access."""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from hostlens import audit
from hostlens.store import Store

FIXTURE = Path(__file__).resolve().parent / "samples/security.xml"
SAMPLE_TIME = 1798188128


def _trial():
    items, skipped = audit.parse_xml(FIXTURE.read_bytes(), b"synthetic-data-only")
    if skipped:
        raise ValueError("Unexpected invalid sample records")
    state = dict(at=SAMPLE_TIME, procs=[], conns=[])
    config = dict(disabled_rules=[],burst_threshold=8)
    with closing(Store(":memory:")) as store:
        first = store.record(state, [], True, config, items)
        again = store.record(state, [], True, config, items)
        events = store.events()
        records = audit.recent(store.db)
        if (len(records) != 9 or first != 4 or again or len(events) != first or
                {e["rule"] for e in events} != set(audit.RULE_IDS.values())):
            raise RuntimeError("Replay mismatch")
        return events, records, again


def replay():
    events, records, _ = _trial()
    return events, records


def summary():
    """Run the same two passes as the CLI, with no input from the host or request."""
    alerts, records, again = _trial()
    return dict(source="synthetic", records=len(records), first=len(alerts), second=again,
                rules=[dict(code=e["rule"], title=e["title"], eid=e["evidence"]["事件 ID"])
                       for e in sorted(alerts, key=lambda e: e["rule"])])


def run():
    alerts, records, again = _trial()
    print("HostLens 2.3.1 · 合成日志演练 · 独立内存数据库")
    for e in reversed(alerts):
        dt = datetime.fromtimestamp(e["at"],timezone.utc).strftime("%H:%M:%S")
        print(f'{dt} UTC  {e["rule"]}  {e["title"]}  {e["object"]}')
    print(f"共 {len(records)} 条合成事件，生成 {len(alerts)} 条告警，重复回放新增 {again} 条。")
