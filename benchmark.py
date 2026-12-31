"""Repeatable FIM microbenchmark. Uses only an automatically removed temporary directory."""
from contextlib import closing
from math import ceil
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
import platform

from hostlens.collect import file_scope
from hostlens.store import Store


def main():
    with TemporaryDirectory(prefix="hostlens-bench-") as tmp, closing(Store(Path(tmp) / "bench.db")) as store:
        root = Path(tmp) / "watch"
        root.mkdir()
        paths = [root / f"item-{i:03}.txt" for i in range(100)]
        original, updated = b"A" * 65536, b"B" * 65536
        for path in paths:
            path.write_bytes(original)

        def measure(tick, expected):
            begin = perf_counter()
            group = file_scope(root)
            state = {"at": tick, "procs": [], "conns": []}
            hits = store.record(state, [group], True, {"burst_threshold":8, "disabled_rules":[]})
            duration = (perf_counter() - begin) * 1000
            if group.issues or len(group.items) != 100 or hits != expected:
                raise RuntimeError(f"Unexpected result: {group.issues} {len(group.items)} files, {hits} alerts")
            return duration

        measure(0, 0)  # establish the first snapshot, not timed
        samples = [measure(tick, 0) for tick in range(1, 31)]
        for path in paths[:8]:
            path.write_bytes(updated)
        burst = measure(31, 9)
        measure(32, 0)
        print(f"{platform.system()} · Python {platform.python_version()} · FIM + SQLite only")
        print("100 files × 64 KiB · 30 unchanged scans (warm cache)")
        print(f"median {median(samples):.2f} ms · p95 {sorted(samples)[ceil(.95*len(samples))-1]:.2f} ms")
        print(f"8 same-size edits: {burst:.2f} ms · 8 FIM-01 + 1 FIM-02 · next scan: 0 hits")


if __name__ == "__main__":
    main()
