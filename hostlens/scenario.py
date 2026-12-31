"""A reproducible demonstration. All process and TCP rows are Python dictionaries."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from hostlens import scenes
from hostlens.lab import experiments, measure
from hostlens.store import Store
from .replay import SAMPLE_TIME as T


def observations():
    """Synthetic snapshots, no programs launched, no network activity."""
    parent = dict(name="explorer.exe", pid=1024, ppid=820, born=T-16000, temp=False,
                  path=r"C:\Windows\explorer.exe", rss=165465292)
    app = dict(name="UpdateHelper.exe", pid=6480, ppid=1024, born=T-258, temp=True,
               path=r"C:\Users\Demo\AppData\Local\Temp\UpdateHelper.exe", rss=17616076)
    child = dict(name="UpdateTray.exe", pid=1036, ppid=6480, born=T-218, temp=False,
                 path=r"C:\Program Files\Example\UpdateTray.exe", rss=5242880)
    listener = dict(name=app["name"], pid=6480, state="LISTEN", local="0.0.0.0:8080",
                    local_ip="0.0.0.0",remote="—",remote_ip="")
    connection = dict(name=app["name"], pid=6480, state="ESTABLISHED",
                      local="192.168.1.24:52403",local_ip="192.168.1.24",
                      remote="1.1.1.1:443",remote_ip="1.1.1.1")
    replacement = dict(app, name="Editor.exe", born=T-150, temp=False,
                       path=r"C:\Program Files\Example\Editor.exe")
    return [
        dict(at=T-300,procs=[parent],conns=[]),
        dict(at=T-255,procs=[parent,dict(app,rss=8388608)],conns=[]),
        dict(at=T-237,procs=[parent,dict(app,rss=12582912)],conns=[listener]),
        dict(at=T-216,procs=[parent,app,child],conns=[listener,connection]),
        dict(at=T-205,procs=[parent,app,child],conns=[listener,connection]),
        dict(at=T-190,procs=[parent],conns=[]),
        dict(at=T-145,procs=[parent,replacement],conns=[]),
    ]


def replay_process(path=":memory:"):
    config = dict(disabled_rules=[],burst_threshold=8,capture_scenes=True)
    with closing(Store(path)) as store:
        found = [store.record(s,[],True,config) for s in observations()]
        if found != [0,1,1,1,0,0,0]:
            raise RuntimeError("Unexpected observation sequence")
        events = store.events()
        evidence = scenes.read(store.db, [e["id"] for e in events])
    return events, evidence


def run():
    print("HostLens 2.3.1 · 合成样本实验 · 不连接真实主机采集器")
    with TemporaryDirectory(prefix="hostlens-lab-") as folder:
        path=Path(folder)/"experiment.sqlite3"
        events, before = replay_process(path)
        with closing(Store(path)) as store:
            after = scenes.read(store.db, [e["id"] for e in events])
        if before != after or after["total"] != 3:
            raise RuntimeError("Evidence did not survive database reopen")
        print("进程回放 · 7 次合成观察，含进程退出和 PID 复用。重新打开临时数据库后")
        for frame in after["frames"]:
            rule=next(e["rule"] for e in events if e["id"] in frame["eventIds"])
            print(f'  +{frame["at"]-after["frames"][0]["at"]:02d} 秒  {rule}　'
                  f'TCP {frame["tcpCount"]} 条　直接子进程 {frame["childCount"]} 个')
    print("\n阈值试验 · 每条规则 12 个虚构案例。结果只描述这批样本。")
    for name, section in experiments().items():
        for threshold in (3,5,8,10):
            r=measure(section,threshold)
            print(f'{name}  阈值 {threshold:2}   TP {r["tp"]}  FP {r["fp"]}  '
                  f'FN {r["fn"]}  TN {r["tn"]}   F1 {r["f1"]:.3f}')


if __name__ == "__main__":
    run()
