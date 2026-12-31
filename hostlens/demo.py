"""Build a standalone interview demo, using synthetic observations and actual rule functions."""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import random

from hostlens import health
from hostlens.rules import catalog, diff, signals, temp_image
from hostlens.web import render
from hostlens.filelab import exercise
from .replay import replay
from .scenario import observations, replay_process
from hostlens.lab import experiments


T = int(datetime(2026, 12, 25, 16, 42, 8, tzinfo=timezone(timedelta(hours=8))).timestamp())
WATCH = r"C:\HostLens\watch"
REG = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
HOSTS = r"C:\Windows\System32\drivers\etc\hosts"
TEMP = r"C:\Users\Demo\AppData\Local\Temp"


def digest(value):
    return sha256(value.encode()).hexdigest()


def proc(rng, name, pid, path, rss, parent=1024):
    return dict(name=name, pid=pid, ppid=parent, path=path, temp=temp_image(path),
                rss=int(rss * 1048576), born=T - rng.randint(100, 15600))


def conn(p, port, remote=None):
    ip = "192.168.1.24" if remote else "0.0.0.0"
    return dict(name=p["name"], pid=p["pid"], state="ESTABLISHED" if remote else "LISTEN",
                local_ip=ip, local=f"{ip}:{port}", remote_ip=remote or "",
                remote=f"{remote}:443" if remote else "—")


def sample():
    rng = random.Random(42)
    apps = ["Code", "msedge", "explorer", "WeChat", "OneDrive", "SearchHost", "RuntimeBroker",
            "WindowsTerminal", "Notepad", "taskhostw", "TextInputHost", "dwm", "python", "svchost",
            "SystemSettings", "StartMenuExperienceHost", "ctfmon", "ShellExperienceHost", "audiodg",
            "msedgewebview2", "SecurityHealthSystray", "WidgetService", "conhost", "sihost",
            "ApplicationFrameHost", "dllhost", "spoolsv", "WmiPrvSE", "fontdrvhost", "dasHost"]
    names = apps + ["svchost"] * 43 + ["msedge"] * 18 + ["Code"] * 12 + ["RuntimeBroker"] * 10
    names += ["msedgewebview2"] * 8 + ["WeChat"] * 4
    procs = []
    for i, app in enumerate(names):
        exe = app + ".exe"
        folder = ("C:\\Program Files\\" + app if app in ("msedge", "Code", "WeChat", "OneDrive",
                  "python", "msedgewebview2") else r"C:\Windows\System32")
        if app == "explorer":
            folder = r"C:\Windows"
        procs.append(proc(rng, exe, 1016 + i * 4, folder + "\\" + exe,
                          [476.3, 352.1, 157.8, 197.6][i] if i < 4 else rng.uniform(1, 122), 820 if i == 2 else 1024))
    temp = proc(rng, "UpdateHelper.exe", 6480, TEMP + "\\UpdateHelper.exe", 16.8)
    temp["born"] = T - 258
    procs[2]["born"] = T - 16000
    # A synthetic tree, with parent instances older than each child.
    for parent_idx, label in [(0, "Code.exe"), (1, "msedge.exe"), (3,"WeChat.exe"), (13,"svchost.exe")]:
        parent = procs[parent_idx]
        parent["born"] = T-15800
        for item in procs:
            if item["name"] == label and item is not parent:
                item["ppid"] = parent["pid"]
    scenario = observations()[3]
    procs[5] = scenario["procs"][2]
    assert temp == scenario["procs"][1]
    procs.append(temp)
    sockets = [conn(temp, 52403, "1.1.1.1"), conn(temp, 8080)]
    sockets += [conn(procs[i], 50336 + i, f"192.0.2.{i+2}") for i in range(16)]
    sockets += [conn(procs[i], 51100 + i, f"198.51.100.{i+2}") for i in range(12)]
    sockets += [conn(procs[i], 14100 + i) for i in range(6)]
    procs.sort(key=lambda p: -p["rss"])
    paths = ["policy.txt", "settings.json", "report.docx", "readme.md", "backup.ini", "notes.txt",
             "weekly.csv", "client.conf", "rules.json", "config.yaml", "sample.log", "index.html",
             "checklist.txt", "LICENSE", "network.ini", "version.txt", "package.json", "main.py",
             "app.css", "profile.ini", "study.md", "targets.csv", "report.pdf"]
    files = [dict(name=n, path=WATCH + "\\" + n, sha=digest(n), size=rng.randint(120, 28565),
                  mtime=T - (2700 if i == 0 else rng.randint(1900, 350000)), kind="files") for i,n in enumerate(paths)]
    files.append(dict(name="hosts", path=HOSTS, sha=digest("hosts"), size=838, mtime=T-312800, kind="hosts"))
    startup = [dict(name=n, path=REG, sha=digest(n)) for n in
               ["OneDrive", "SecurityHealth", "Teams", "AudioManager", "CloudSync", "OneNote", "InputHelper", "WidgetHost"]]
    # A known template rollout and a same-content move in one synthetic scan.
    before, after = {}, {}
    for ix in (4, 14, 19):
        row = files[ix]
        before[row["path"]] = row["sha"]
        row.update(sha=digest("ini-template"), size=len("ini-template"), mtime=T-4400)
        after[row["path"]] = row["sha"]
    before[WATCH + "\\draft.txt"] = files[5]["sha"]
    after[files[5]["path"]] = files[5]["sha"]
    files[5]["mtime"] = T-4400
    combined = diff("files", WATCH, before, after, True, 8)
    observed = list(signals(procs, sockets[:2]).values())
    templates = {e["rule"]: e for e in observed}
    for kind, key, path, name in [("hosts", "SYS-01", HOSTS, "hosts"),
                                  ("files", "FIM-01", files[0]["path"], "policy.txt"),
                                  ("startup", "RUN-01", REG + "\\CloudSync", "CloudSync")]:
        templates[key] = diff(kind, WATCH, {} if kind == "startup" else {path: digest("previous")},
                              {path:digest(name)}, True, 8)[0]
    templates["FIM-02"] = diff("files", WATCH, {}, {f["path"]: f["sha"] for f in files[:9]}, True, 8)[-1]
    policy = files[0]
    clean = digest("approved policy")
    pins = [dict(path=policy["path"], name=policy["name"], sha=clean, at=T-3600, rev=1,
                 current=policy["sha"], state="changed")]
    pin_log = [dict(id=1, path=policy["path"], at=T-3600, operation="pin",
                    before_sha=None, after_sha=clean)]
    templates["FIM-03"] = dict(rule="FIM-03", title="文件偏离固定基准", level="high",
                               object=policy["name"], evidence={"位置":policy["path"], "变化类型":"偏离基准",
                               "上次摘要":clean, "本次摘要":policy["sha"], "基准摘要":clean, "基准版本":1})
    entries = []

    def add(code, age, status="open"):
        ts = T - age
        history = [] if status == "open" else [dict(at=ts+80, status=status,
                    note="示例复核 · 已核对变更记录" if status == "closed" else "示例复核 · 已确认是预期操作")]
        item = deepcopy(templates[code])
        if age > 86400 - 12000:
            ev = item["evidence"]
            if code in ("NET-01", "PROC-01"):
                ev["进程启动时间"] = ts - 60
                ev["PID"] = 8000 + len(entries)
            if code == "FIM-01":
                f = files[1 + len(entries) % (len(files) - 2)]
                item["object"] = f["name"]
                ev["位置"] = f["path"]
                ev["本次摘要"] = f["sha"]
        entries.append(dict(**item, at=ts, first=ts, hits=1, status=status,
                            history=history, rev=1+len(history)))
    historic, trace = replay_process()
    add("FIM-03", 2700)
    add("RUN-01", 5021, "closed")
    linked = []
    for event in combined:
        item = dict(**event, at=T-4400, first=T-4400, hits=1, status="closed", rev=2,
                    history=[dict(at=T-4290, status="closed", note="示例复核 · 已核对模板发布和笔记整理记录")])
        linked.append(item)
        entries.append(item)
    old_process_ids = {item["id"]:item for item in historic}
    entries.extend(historic)
    for days, count in enumerate([3, 7, 4, 6, 2, 5, 4, 6, 3, 2, 5, 4, 1], 1):
        for j in range(count):
            code = ["FIM-01", "NET-01", "PROC-01", "RUN-01", "SYS-01", "FIM-01", "FIM-02"][j]
            add(code, 86400*days + rng.randint(-12000, 20000), "closed" if j%3 else "false")
    audit_alerts, audit_rows = replay()
    for item in audit_alerts:
        if item["rule"] == "WIN-04":
            item.update(status="closed",rev=2,history=[dict(at=item["at"]+20,status="closed",note="示例复核 · 已核对维护记录")])
        entries.append(item)
    entries.sort(key=lambda item: item["at"], reverse=True)
    for i, item in enumerate(entries):
        item["id"] = len(entries) - i
    # The demo mixes several fixtures. Remap only the process fixture's original IDs.
    for frame in trace["frames"]:
        frame["eventIds"] = [old_process_ids[key]["id"] for key in frame["eventIds"]]
    # Only show fixture file alerts from the last seven days with a known path.
    recent_files = [[e] for e in entries if e["rule"] in ("FIM-01","FIM-03")
                    and T-e["at"] <= 7*86400 and e not in linked]
    recent_files.append(linked)
    recent_files.sort(key=lambda group: group[0]["at"])
    file_batches = [dict(id=i, at=group[0]["at"], scope=WATCH, ids=[e["id"] for e in group],
                         complete=True, previousComplete=True, expected=len(group))
                    for i, group in enumerate(recent_files, 1)][::-1]
    # Illustrative history. Live charts only use samples recorded in the current session.
    series = [
        [118,121,120,119,124,127,123,125,122,121,125,127,125,128,131,127,125,126,124,129,128,126,127,126],
        [29,31,32,29,28,32,36,35,33,34,40,36,32,31,34,36,34,37,39,34,32,34,37,36],
        [17,17,17,17,19,19,18,18,18,18,20,20,20,22,22,22,22,22,21,21,24,24,24,24],
        [6,6,6,6,6,6,6,7,7,7,7,7,7,7,7,7,7,7,7,8,8,8,8,8]]
    samples = [dict(at=T-(23-i)*300, counts=[s[i] for s in series]) for i in range(24)]
    samples[-1]["counts"] = list(map(len, [procs,sockets,files,startup]))
    return dict(mode="demo", health=dict.fromkeys(health.CHANNELS,"ok"), healthDemo=health.fixture(T), at=T, os="Windows 11", host="STUDY-PC", boot=T-25256,
                cpu=23.6, mem=54.2, disk=68.5, windows=True, issues=[], partial=0, interval=5,
                procs=procs, conns=sockets, files=files, startups=startup, samples=samples, roots=[WATCH],
                frames=trace["frames"], lab=experiments(), captureScenes=True,
                fileLab=exercise(), fileBatches=file_batches,
                replacement=observations()[-1]["procs"][-1],
                auditRows=audit_rows, audit=dict(code="ok",checked=T,success=T,count=len(audit_rows),
                    message="合成 Security 日志 · 已通过正式规则引擎回放。"),
                pins=pins, pinLog=pin_log, testDigests=[clean,policy["sha"]], events=entries, rules=catalog([],True,8), scenarios=templates, failure="")


def page():
    return render(sample()).encode("utf-8")
