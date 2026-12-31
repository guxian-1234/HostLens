"""Portable acceptance checks. No live collector, host inventory, network or user DB."""
from contextlib import closing
from datetime import datetime
from html import escape
from pathlib import Path
import platform
import sqlite3
from tempfile import TemporaryDirectory

from . import __version__, audit, health
from .collect import is_link
from .filelab import exercise
from .pins import Conflict
from .replay import FIXTURE, SAMPLE_TIME, replay
from .scenario import observations, replay_process
from .store import Store

CONFIG = dict(disabled_rules=[], burst_threshold=8, capture_scenes=True)


def check_files():
    trial = exercise()
    return (trial["passed"] == len(trial["steps"]) == 6 and trial["hits"] == 10
            and trial["steps"][4]["actual"] == ["FIM-01"] * 3 + ["FIM-02", "FIM-05"])


def check_process():
    events, result = replay_process()
    return result["total"] == 3 and {e["rule"] for e in events} == {"PROC-01", "NET-01", "COR-01"}


def check_readers():
    s = observations()
    with closing(Store(":memory:")) as db:
        tcp_missing = dict(s[1], readErrors=["tcp"])
        counts = [db.record(row, [], ok, CONFIG) for row, ok in
                  ((s[0], True), (tcp_missing, False), (s[5], True))]
        return counts == [0, 1, 0] and [e["rule"] for e in db.events()] == ["PROC-01"]


def check_visibility():
    s = observations()
    masked = [dict(p, path="", temp=False) if p["pid"] == 6480 else p for p in s[4]["procs"]]
    with closing(Store(":memory:")) as db:
        sequence = [s[0], s[3], dict(s[4], procs=masked, partial=1), s[4]]
        return [db.record(row, [], True, CONFIG) for row in sequence] == [0, 3, 0, 0]


def check_audit():
    events, rows = replay()
    return len(rows) == 9 and len(events) == 4 and sum(r["signaled"] for r in rows) == 4


def check_late():
    rows, skipped = audit.parse_xml(FIXTURE.read_bytes(), b"synthetic-data-only")
    failures = sorted([r for r in rows if r["eid"] == 4625], key=lambda r: r["record"])[:5]
    with closing(Store(":memory:")) as db:
        state = dict(at=SAMPLE_TIME, procs=[], conns=[])
        counts = [db.record(state, [], True, CONFIG, batch)
                  for batch in (failures[1:], failures[:1], failures)]
        return not skipped and counts == [0, 1, 0] and db.events()[0]["evidence"]["记录编号"] == 7405


def check_rollback():
    with TemporaryDirectory(prefix="HostLens-check-") as folder:
        path = Path(folder) / "trial.sqlite3"
        with closing(Store(path)) as db:
            for row in observations()[:3]:
                db.record(row, [], True, CONFIG)
            ids = [{"id": e["id"], "rev": e["rev"]} for e in db.events()]
            if len(ids) != 2:
                return False
            try:
                db.review_many([ids[0], dict(ids[1], rev=99)], "closed", "过期")
            except Conflict:
                if any(e["status"] != "open" or e["history"] for e in db.events()):
                    return False
            else:
                return False
            db.review_many(ids, "closed", "演练复核")
        with closing(Store(path)) as db:
            events = db.events()
            return (len(events) == 2 and all(e["status"] == "closed" and
                    e["history"][0]["note"] == "演练复核" for e in events)
                    and db.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    and not db.db.execute("PRAGMA foreign_key_check").fetchall())


def check_health():
    data = health.fixture(SAMPLE_TIME)["1"]
    return (data["occupied"], data["constrained"], data["failures"], len(data["slots"])) == (57, 10, 1, 60)


TESTS = (
    ("F01", "文件与固定基准", "在临时目录完成 6 轮读取，核对 10 条文件告警。", check_files),
    ("P01", "进程现场回放", "回放 7 次观察，进程退出后仍能读到 3 个历史现场。", check_process),
    ("P02", "单路采集中断", "模拟 TCP 暂时不可读，仍能记录只出现一轮的进程。", check_readers),
    ("P03", "进程重复计数", "路径短暂不可见并恢复后，同一实例没有重复告警。", check_visibility),
    ("W01", "安全日志去重", "9 条合成日志命中 4 条告警，回放相同输入不重复触发。", check_audit),
    ("W02", "日志乱序到达", "较早日志晚到，按发生时间补齐第 5 次失败，只触发一次。", check_late),
    ("D01", "复核与重启", "过期提交整组回滚，正确复核后重开数据库，中文备注保持一致。", check_rollback),
    ("H01", "采集健康统计", "60 分钟内有 57 分钟留下记录，包含 10 次受限和 1 次整轮失败。", check_health),
)


def evaluate():
    results = []
    for code, title, success, check in TESTS:
        try:
            ok = check() is True
        except (OSError, sqlite3.Error):
            ok, failure = False, "请检查临时目录的可写权限、磁盘空间和解压是否完整。"
        except Exception:
            ok, failure = False, "演练未完成。请重新完整解压，并保留本项编号。"
        else:
            failure = "结果和预期不符。请保留本项编号、系统和 Python 版本。"
        results.append(dict(code=code, title=title, ok=ok, detail=success if ok else failure))
    passed = sum(r["ok"] for r in results)
    return dict(schema=1, source="isolated", version=__version__, platform=platform.system(),
                python=platform.python_version(), passed=passed, total=len(results),
                ok=passed == len(results), checks=results)


def render(result):
    """Only static labels and check summaries. Never include a local exception, path or inventory."""
    cards = []
    for item in result["checks"]:
        state, label = ("ok", "通过") if item["ok"] else ("fail", "需检查")
        cards.append(f"""<li class="{state}"><div><span>{escape(item['code'])}</span>
        <strong>{escape(item['title'])}</strong><b>{label}</b></div><p>{escape(item['detail'])}</p></li>""")
    total = result["total"]
    summary = "离线验收通过" if result["ok"] else "有项目需要检查"
    advice = ("在 Windows 上双击 Start.bat，或安装项目依赖后运行 python run.py。打开「文件监控」，点击「验证告警」，"
              "确认后会在默认 watch 目录创建一份测试文本。看到 FIM-01 后即可复核。"
              if result["ok"] else "请先查看未通过项目。反馈时发检查编号、系统和 Python 版本即可，不要发送数据库或会话链接。")
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HostLens · {summary}</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f2f6fb;color:#152a4a;font:15px/1.6 'Segoe UI','Microsoft YaHei','Noto Sans CJK SC',sans-serif}}
main{{width:min(94%,924px);margin:36px auto}}header{{border-radius:22px;padding:28px 32px;background:linear-gradient(117deg,#102b5c,#204bad);color:white}}
.brand,li div,.hero{{display:flex;align-items:center}}.brand{{font:bold 19px Arial,sans-serif;letter-spacing:-.4px}}
.brand svg{{margin-right:9px}}.brand small{{font:13px monospace;margin-left:auto;color:#c7e5ff}}
.hero{{justify-content:space-between;margin:28px 0 14px}}h1{{margin:0;font-size:30px;line-height:1.34}}
header p{{margin:7px 0 0;font-size:14px;color:#d3e5ff}}.score{{font:700 45px Arial,sans-serif;white-space:nowrap}}
.score small{{font-size:22px;font-weight:400;color:#bed9ff}}.meta{{display:flex;flex-wrap:wrap;margin:6px -4px 0}}
.meta span{{margin:4px 4px 0;padding:3px 10px;border:1px solid #ffffff48;border-radius:6px;color:white;font-size:13px}}
ul{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:18px 0 0;padding:0;list-style:none}}
li,aside{{background:white;border:1px solid #dce6f3;border-radius:14px;padding:19px 21px}}
li span{{font:600 12px monospace;color:#3d65af;background:#edf3ff;border-radius:5px;margin-right:10px;padding:4px 6px}}
li b{{margin-left:auto;font-size:12px;border-radius:15px;color:#08765d;background:#def7ee;padding:3px 10px}}
.fail{{border-color:#f2b38e}}.fail b{{background:#fff0df;color:#9b4216}}li p,aside p{{margin:9px 0 0;color:#526682;font-size:14px}}
aside{{margin-top:16px;border-color:#c9dcfa;background:#e9f2ff}}aside strong{{color:#194ea7}}
footer{{padding:16px 4px;color:#5a6c83;font-size:12px}}
@media(max-width:650px){{main{{margin:14px auto;width:92%}}ul{{grid-template-columns:1fr;gap:10px}}header,li,aside{{padding:17px}}h1{{font-size:21px}}.hero{{margin-top:21px}}.score{{font-size:29px}}.score small{{font-size:17px}}header p{{font-size:12px;max-width:92%}}.brand small{{font-size:12px}}}}
@media print{{main{{width:100%;margin:0}}header{{background:#fff;border:1px solid #aaa}}header,header *{{color:#13284c!important}}li,aside{{padding:10px;break-inside:avoid}}}}
</style></head><body><main>
<header><div class="brand"><svg width="27" height="31" viewBox="0 0 32 36" aria-hidden="true"><path d="M16 1L30 6V15Q30 26 16 35Q2 26 2 15V6Z" fill="#346aeb" stroke="#a5ceff" stroke-width="2"/><path d="M6 16H11L14 10L18 22L21 16H26" stroke="#fff" stroke-width="2.4" fill="none"/></svg>HostLens <small>v{escape(result['version'])}</small></div>
<div class="hero"><div><h1>{summary}</h1><p>临时文件与合成事件 · 未读取本机清单和安全日志</p></div>
<div class="score">{result['passed']}<small> / {total}</small></div></div>
<div class="meta"><span>{escape(result['platform'])}</span><span>Python {escape(result['python'])}</span><span>离线验收</span></div></header>
<ul>{''.join(cards)}</ul><aside><strong>下一步</strong><p>{advice}</p></aside>
<footer>报告只说明以上样本在所示环境中的执行结果。它不能证明设备安全，也不代表 Windows 日志权限已通过检查。</footer>
</main></body></html>"""


def save_report(result, base):
    folder = Path(base) / "TestResults"
    folder.mkdir(exist_ok=True, mode=0o700)
    if is_link(folder.lstat()) or folder.resolve() != folder:
        raise ValueError("请使用不含链接的报告目录")
    name = "HostLens-Check-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".html"
    target = folder / name
    with target.open("xb") as stream:
        stream.write(render(result).encode("utf-8"))
    return target
