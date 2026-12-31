"""On-demand Windows readiness check. Parse the commands as data without running them."""
import json
import subprocess
from . import windows_defense as win, __version__


def check_syntax():
    system = win.system_path()
    programs = [win.STATUS]
    for action in win.LABELS:
        rule = None
        if action in (*win.DIRECTIONS, "undo"):
            rule = dict(ip="1.1.1.1", direction="inbound" if action=="undo" else action,
                        name=win.PREFIX + "0"*32)
        programs.append(win.script(action,rule))
    # Static PS parser only. No Invoke-Expression, script blocks or UAC.
    parser = (
        "$ErrorActionPreference='Stop';"
        "$samples=ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd());"
        f"if($samples.Count -ne {len(programs)}){{exit 2}};"
        "foreach($src in $samples){$t=$null;$e=$null;"
        "$null=[System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$t,[ref]$e);"
        "if($e.Count -ne 0){exit 3}};exit 0")
    subprocess.run([win.shell_program(system), *win.FLAGS, parser],cwd=system,
                   input=json.dumps(programs).encode("ascii"), stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20, check=True)


def show(data):
    def yes(key):
        return {True:"是",False:"否",None:"未核实"}[data.get(key)]

    print("Defender 为主防病毒引擎    ", yes("engine"))
    print("实时防护已开启             ", yes("realtime"))
    print("网络保护的基础条件满足     ", yes("prereq"))
    print("网络保护配置               ", {0:"关闭",1:"阻止",2:"审核"}.get(data.get("network"),"未核实"))
    print("防火墙配置允许本地规则     ", yes("firewall"))
    print("可查询威胁历史             ", "是" if data.get("threats") is not None else "未核实")
    print("\n请在 Start.bat 打开的「主动防护」中查看详情。此检查不能证明电脑安全或真实拦截已生效。")


def main():
    print(f"HostLens {__version__}  /  Windows 主动防护只读检查\n")
    print("不发起扫描或授权，不修改系统设置，不显示威胁名称、路径或地址。",flush=True)
    driver=win.WindowsDriver()
    if not driver.available:
        print("请在 Windows 本机使用 64 位 Python 3.10 或更新版本。")
        return 1
    try:
        check_syntax()
    except (OSError, subprocess.SubprocessError):
        print("未通过系统 PowerShell 语法检查，请核对系统组件和本机策略。")
        return 1
    print("Windows PowerShell 语法检查通过。正在读取系统状态…",flush=True)
    try:
        data=driver.read()
    except (OSError, subprocess.SubprocessError, ValueError):
        print("系统查询未完成，请在 Windows 安全中心核对设置。")
        return 1
    show(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
