"""Six reproducible file snapshots through the real collector and in-memory store.

Create fresh fixture trees only. Neither a user path nor a live database is accepted
by the HTTP interface. Logical names make output identical across operating systems.
"""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from . import batches, pins
from .collect import Scope, file_scope
from .store import Store

SCOPE = "sample"
CONFIG = dict(burst_threshold=3, disabled_rules=[])
STEPS = (
    ("建立基准", "创建 5 个样本并固定 policy.txt 的摘要。",
     "首轮只建立对照。固定基准用于判断后续版本是否与已确认版本一致。", [], "same"),
    ("等长修改", "policy.txt 中的版本号从 A 变为 B，文件大小不变。",
     "内容摘要改变。固定基准偏离优先于普通修改，这个文件只发一条告警。", ["FIM-03"], "changed"),
    ("恢复原文", "policy.txt 恢复为版本 A。",
     "与上次采集相比仍有变化，与固定基准已经一致。历史告警留给人复核。", ["FIM-01"], "same"),
    ("路径变化", "draft.txt 消失，final.txt 出现，二者内容相同。",
     "前后快照中的摘要都唯一，因此配为一组。复制后删除也可产生这一结果，无法断定具体操作。",
     ["FIM-04"], "same"),
    ("模板同步", "三份不同的笔记现在使用同一个模板。",
     "三项修改同时达到演练的批量阈值和内容趋同条件。5 条告警对应 3 个变化文件。正常模板同步也会触发。",
     ["FIM-01"] * 3 + ["FIM-02", "FIM-05"], "same"),
    ("重复副本", "三份笔记内容相同，其中 a.txt 消失，copy.txt 出现。",
     "相同摘要对应多个文件，无法唯一配对。保留新增和删除两项观察，避免猜测去向。",
     ["FIM-01", "FIM-01"], "same"),
)


def _snapshots():
    first = {"policy.txt": "rev=A", "draft.txt": "agenda", "a.txt": "math",
             "b.txt": "science", "c.txt": "history"}
    moved = dict(first)
    moved["final.txt"] = moved.pop("draft.txt")
    template = {**moved, "a.txt": "notes", "b.txt": "notes", "c.txt": "notes"}
    copy = dict(template)
    copy["copy.txt"] = copy.pop("a.txt")
    return (first, {**first, "policy.txt": "rev=B"}, first, moved, template, copy)


def _collect(root, fixture):
    root.mkdir()
    for name, content in fixture.items():
        with (root / name).open("xb") as stream:
            stream.write(content.encode("utf-8"))
    source = file_scope(root)
    if source.issues or len(source.items) != len(fixture):
        raise ValueError("演练采集不完整，请检查临时目录权限")
    return Scope("files", SCOPE, {f"{SCOPE}/{Path(k).name}": v for k, v in source.items.items()})


def exercise(parent=None):
    steps = []
    with TemporaryDirectory(prefix="hostlens-files-", dir=parent) as tmp, closing(Store(":memory:")) as db:
        for i, (fixture, spec) in enumerate(zip(_snapshots(), STEPS, strict=True)):
            name, action, reason, expected, expected_pin = spec
            group = _collect(Path(tmp) / str(i), fixture)
            state = dict(at=1700000000 + 5 * i, procs=[], conns=[])
            db.record(state, [group], False, CONFIG)
            if not i:
                path = SCOPE + "/policy.txt"
                pins.update_reference(db.db, [group], dict(operation="pin", path=path,
                                                         sha=group.items[path], rev=0))
            pin = pins.list_pins(db.db, [group])[0]["state"]
            links = [b for b in batches.recent(db.db) if b["at"] == state["at"]]
            ids = links[0]["ids"] if links else []
            events = [e for e in db.events() if e["id"] in ids]
            actual = sorted(e["rule"] for e in events)
            passed = (actual == expected and pin == expected_pin
                      and len(links) == int(bool(expected))
                      and len(ids) == len(events))
            steps.append(dict(title=name, action=action, reason=reason, expected=expected,
                              actual=actual, passed=passed, pin=pin, events=events,
                              items=group.items))
    return dict(steps=steps, passed=sum(s["passed"] for s in steps),
                hits=sum(len(s["events"]) for s in steps), threshold=CONFIG["burst_threshold"])
