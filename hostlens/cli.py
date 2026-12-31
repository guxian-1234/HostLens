"""Console entry point shared by source launchers and installed wheels."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import webbrowser

from . import __version__
from .service import Monitor, load_config, project_lock
from .web import LocalServer
from .workspace import doctor, prepare


def execute(argv=None, source=None):
    parser = argparse.ArgumentParser(prog="hostlens", description="HostLens 本机安全监控")
    parser.add_argument("--version", action="version", version=f"HostLens {__version__}")
    parser.add_argument("--home", type=Path, help="独立工作目录，存放配置、监控样本和本机数据库")
    parser.add_argument("--port", type=int, default=0, help="本机端口，默认随机")
    parser.add_argument("--no-browser", action="store_true", help="仅在终端显示本机链接")
    parser.add_argument("--json", action="store_true", help="以 JSON 显示自检或离线验收结果")
    parser.add_argument("--report", action="store_true", help="为离线验收保存 HTML 报告")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="仅采集一次并写入工作目录")
    mode.add_argument("--check", action="store_true", help="运行离线验收，无需安装第三方依赖")
    mode.add_argument("--doctor", action="store_true", help="检查运行环境，不采集真实主机")
    mode.add_argument("--file-lab", action="store_true", help="在临时目录复现六步文件实验")
    mode.add_argument("--export-demo", type=Path, metavar="FILE.html", help="生成离线演示，拒绝覆盖已有文件")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("端口范围为 0 至 65535")
    if args.json and not (args.doctor or args.check):
        parser.error("--json 只能与 --doctor 或 --check 一起使用")
    if args.report and not args.check:
        parser.error("--report 只能与 --check 一起使用")
    if args.check:
        from .checks import evaluate, save_report
        result = evaluate()
        target = save_report(result, Path.cwd().resolve()) if args.report else None
        if args.json:
            print(json.dumps(result, ensure_ascii=True))
        else:
            print(f"HostLens {__version__} · 离线验收 · 仅使用临时文件与合成数据")
            for r in result["checks"]:
                print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['code']} {r['title']}  {r['detail']}")
            print(f"通过 {result['passed']}/{result['total']} 项。未检查本机日志权限。")
        if target and not args.json:
            print(f"已保存 TestResults/{target.name}")
            if not args.no_browser:
                try:
                    opened = webbrowser.open(target.as_uri())
                except (webbrowser.Error, OSError):
                    opened = False
                if not opened:
                    print("浏览器未打开。请从 TestResults 目录手动打开报告。")
        return int(not result["ok"])
    if args.export_demo:
        from .demo import page
        target = args.export_demo
        if target.suffix.lower() != ".html":
            parser.error("请选择 .html 文件")
        html = page()
        with target.open("xb") as out:
            out.write(html)
        print("已生成离线演示。未读取本机监控数据。")
        return 0
    if args.file_lab:
        from .filelab import exercise
        report = exercise()
        for i, step in enumerate(report["steps"], 1):
            print(f'{i:02d}  {step["title"]}  {"PASS" if step["passed"] else "FAIL"}')
            print(f'    命中 {" / ".join(step["actual"]) or "无"}')
            print(f'    {step["reason"]}')
        total = len(report["steps"])
        print(f'{report["passed"]}/{total} 项通过，命中 {report["hits"]} 条。临时样本已清理。')
        return int(report["passed"] != total)
    base = (args.home or source or (Path.home() / "HostLensData")).expanduser().resolve()
    if args.doctor:
        result = doctor(base)
        if args.json:
            print(json.dumps(result, ensure_ascii=True))
        else:
            for item in result["checks"]:
                print(f'[{"OK" if item["ok"] else "FAIL"}] {item["name"]}')
            print("这里只检查依赖和配置。实际监控权限请在启动后的采集健康页核对。")
        return int(not result["ok"])
    prepare(base)
    config = load_config(base)
    with project_lock(base / ".hostlens"), closing(Monitor(base, config)) as monitor:
        if args.once:
            hits = monitor.sample()
            s = monitor.view()
            print(f"进程 {len(s['procs'])} · TCP {len(s['conns'])} · 文件 {len(s['files'])} · 命中 {hits}")
            for issue in s["issues"]:
                print(issue)
            return 0
        with LocalServer(monitor, args.port) as server:
            monitor.sample()
            monitor.thread.start()
            print("\nHostLens 正在本机运行。请勿分享含会话密钥的地址。按 Ctrl+C 停止。\n")
            print(server.url, flush=True)
            if not args.no_browser:
                webbrowser.open(server.url)
            try:
                server.serve_forever(poll_interval=.25)
            except KeyboardInterrupt:
                print("\n已停止。")
    return 0


def main(argv=None, source=None):
    try:
        return execute(argv, source)
    except (ImportError, OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        print(f"启动失败，请检查依赖、配置、权限或输出文件。\n{exc}", file=sys.stderr)
        return 1
