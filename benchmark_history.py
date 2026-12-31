"""Compare full and unchanged JSON responses with a fixed, entirely synthetic host."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from build_demo import sample
from hostlens.collect import Scope
from hostlens.service import Monitor


def encoded_size(data):
    return len(json.dumps(data, separators=(",", ":")).encode("utf-8"))


def measure():
    config = dict(interval=5, burst_threshold=8, disabled_rules=["FIM-02","COR-01"], watch_dirs=[])
    with TemporaryDirectory(prefix="hostlens-history-") as tmp:
        base = Path(tmp)
        (base / ".hostlens").mkdir()
        with closing(Monitor(base, config)) as monitor:
            # No scanner calls. The only data here are synthetic demo assets and fixture events.
            state = sample()
            for key in ("events", "scenarios", "pins", "pinLog", "auditRows", "testDigests", "lab", "frames", "replacement", "fileLab", "fileBatches", "healthDemo"):
                state.pop(key)
            monitor.samples.extend(state.pop("samples"))
            monitor.snapshot = state
            groups = [Scope("files",f"data-{index}") for index in range(2)]
            monitor.store.record(state,groups,True,config)
            for group in groups:
                group.items = {f"{group.name}/entry-{i:03}.txt":sha256(str(i).encode()).hexdigest()
                               for i in range(500)}
            monitor.store.record(state,groups,True,config)
            full = monitor.view()
            delta = monitor.view(full["historyTag"])
            if len(full["events"]) != 1000 or "events" in delta or "pinLog" in delta or "auditRows" in delta or "fileBatches" in delta:
                raise RuntimeError(f"Unexpected response history with {len(full['events'])} events")
            rebuilt = dict(delta,events=full["events"],pinLog=full["pinLog"],auditRows=full["auditRows"],fileBatches=full["fileBatches"],sameHistory=False)
            if rebuilt != full:
                raise RuntimeError("Reconstructed data does not match full response")
            return encoded_size(full), encoded_size(delta)


if __name__ == "__main__":
    start, end = measure()
    print(f"1000 synthetic alerts, unchanged history · full {start:,} B · repeated {end:,} B")
    print(f"JSON payload reduction: {100*(1-end/start):.2f}% · identical reconstructed data")
