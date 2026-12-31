"""Deterministic, synthetic threshold experiments. No host observations or live DB."""
from contextlib import closing
from functools import lru_cache
import json
from pathlib import Path
import sqlite3

from . import audit
from .rules import diff

SAMPLES = Path(__file__).resolve().parent / "samples" / "lab.json"


def login_check(db, times, mode, threshold):
    # A sample is independent, including its own cooldown. Clock starts at an arbitrary epoch.
    db.execute("DELETE FROM audit_events")
    base = 1700000000
    rows = [dict(at=base+t, uid=f"row-{i}", record=i, eid=4625,
                 subject="" if mode == "unknown" else "student",
                 source="" if mode == "nosource" else ("B" if mode=="split" and i%2 else "A"),
                 logon="3") for i,t in enumerate(times,1)]
    result = audit.ingest(db, rows, rows[-1]["at"], threshold=threshold)
    return [(at-base,e["evidence"]["失败次数"]) for at,e in result]


def file_check(rounds, threshold):
    marks = []
    for i, counts in enumerate(rounds,1):
        for j, count in enumerate(counts,1):
            folder = f"directory-{j}"
            after = {f"{folder}/file-{n}": "v2" for n in range(count)}
            before = dict.fromkeys(after,"v1")
            alerts = diff("files",folder,before,after,True,threshold)
            if any(e["rule"] == "FIM-02" for e in alerts):
                marks.append((i,j,count))
    return marks


def evaluate(corpus, file_threshold=8):
    """Keep all results from the production functions so the single-file demo needs no Python."""
    output = {}
    modes = {"same":"同一来源", "split":"两个来源交替", "unknown":"账号缺失", "nosource":"来源未知"}
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.executescript(audit.SCHEMA)
        for code in ("WIN-01","FIM-02"):
            thresholds = list(range(2,21))
            if code == "FIM-02" and file_threshold > 20:
                thresholds.append(file_threshold)
            rows=[]
            for row in corpus[code]:
                key, name, expected, data = row[:4]
                if code == "WIN-01":
                    inputs=modes[row[4]]+" · 失败时刻（秒）"+"、".join(map(str,data))
                    results = [login_check(db, data, row[4], n) for n in thresholds]
                else:
                    inputs = "　".join(f"第 {i} 轮 "+" / ".join(str(v)+" 个" for v in counts)
                                      for i,counts in enumerate(data,1))
                    results = [file_check(data,n) for n in thresholds]
                rows.append(dict(id=key, name=name, expected=expected, why=row[-1],
                                 inputs=inputs, results=results))
            output[code] = dict(thresholds=thresholds, rows=rows)
    return output


@lru_cache(maxsize=2)
def experiments(file_threshold=8):
    return evaluate(json.loads(SAMPLES.read_text(encoding="utf-8")),file_threshold)


def measure(section, threshold):
    pos = section["thresholds"].index(threshold)
    counts = dict(tp=0,fp=0,fn=0,tn=0)
    for sample in section["rows"]:
        hit = bool(sample["results"][pos])
        label = ("tp" if hit else "fn") if sample["expected"] else ("fp" if hit else "tn")
        counts[label] += 1
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    def ratio(n,d):
        return n / d if d else None
    return dict(**counts,precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1=ratio(2*tp,2*tp+fp+fn))
