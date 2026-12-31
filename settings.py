"""Local-only graphical editor. No directory selection or config writes over HTTP."""
from pathlib import Path
from tempfile import NamedTemporaryFile
import json
import os
import sys

from hostlens.service import project_lock, validate_config
from hostlens.rules import RULES
from hostlens.workspace import prepare


def commit(base, original, options):
    """Reject conflicting edits and replace the file only after a complete write."""
    validate_config(base, options)
    path = base / "config.json"
    payload = (json.dumps(options, ensure_ascii=False, indent=2) + "\n").encode()
    with project_lock(base / ".hostlens"):
        if path.is_symlink() or path.resolve() != path:
            raise ValueError("不能保存到链接文件")
        if path.read_bytes() != original:
            raise ValueError("配置已被其他程序修改，请重新打开设置")
        tmp = None
        try:
            with NamedTemporaryFile(mode="wb", dir=base, prefix=".settings-", delete=False) as stream:
                tmp = Path(stream.name)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            if tmp:
                tmp.unlink(missing_ok=True)


def window(base):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    prepare(base)
    original = (base / "config.json").read_bytes()
    options = json.loads(original.decode("utf-8-sig"))
    validate_config(base, options)
    app = tk.Tk()
    app.title("HostLens  ·  本地监控设置")
    app.minsize(630, 590)
    app.columnconfigure(0, weight=1)
    app.rowconfigure(0, weight=1)
    wrap = ttk.Frame(app, padding=18)
    wrap.grid(sticky="news")
    wrap.columnconfigure(0, weight=1)
    wrap.rowconfigure(2, weight=1)
    ttk.Label(wrap, text="监控目录", font=("Microsoft YaHei UI", 13, "bold")).grid(sticky="w")
    ttk.Label(wrap, text="最多 5 个本地目录。保留 watch 可使用验证告警。保存前请先停止采集。").grid(
        sticky="w", pady=(5,10))
    box = tk.Listbox(wrap, height=4, width=74, exportselection=False, activestyle="dotbox",
                     highlightthickness=1, relief="solid", borderwidth=0, selectbackground="#295de9")
    box.grid(row=2, column=0, sticky="news")
    for value in options["watch_dirs"]:
        box.insert(tk.END, value)
    scroll = ttk.Scrollbar(wrap, orient="horizontal", command=box.xview)
    scroll.grid(row=3, sticky="ew")
    box.configure(xscrollcommand=scroll.set)
    controls = ttk.Frame(wrap)
    controls.grid(row=4, sticky="w", pady=9)

    def add():
        path = filedialog.askdirectory(parent=app, title="选择本机的小型文件目录", mustexist=True)
        if not path:
            return
        try:
            dirs = [*box.get(0, tk.END), path]
            validate_config(base, dict(options, watch_dirs=dirs))
        except (OSError, RuntimeError, ValueError) as exc:
            messagebox.showerror("无法添加", str(exc), parent=app)
            return
        box.insert(tk.END, path)

    def remove():
        selected = box.curselection()
        if selected:
            box.delete(selected[0])

    ttk.Button(controls, text="添加目录…", command=add).pack(side="left")
    ttk.Button(controls, text="从监控列表移除", command=remove).pack(side="left", padx=10)
    fields = ttk.Frame(wrap)
    fields.grid(row=5, sticky="w", pady=(5,14))
    interval = tk.StringVar(value=str(options["interval"]))
    threshold = tk.StringVar(value=str(options["burst_threshold"]))
    login = tk.StringVar(value=str(options.get("login_threshold",5)))
    for i,(name,variable,upper) in enumerate([("采集间隔（秒）",interval,300),("批量文件数",threshold,500),
                                              ("登录失败次数", login,20)]):
        ttk.Label(fields, text=name).grid(row=0,column=i*2,sticky="w")
        ttk.Spinbox(fields,from_=2,to=upper,width=7,textvariable=variable).grid(row=0,column=i*2+1,padx=(5,15))

    rules = ttk.LabelFrame(wrap, text="启用告警规则", padding=10)
    rules.grid(row=6,sticky="ew",pady=3)
    audit_enabled = tk.BooleanVar(value=options.get("windows_audit",False))
    ttk.Checkbutton(rules, text="只读采集 Windows 安全日志（仅使用当前账户权限）",
                    variable=audit_enabled).grid(row=0,column=0,columnspan=2,sticky="w",padx=7,pady=5)
    capture = tk.BooleanVar(value=options.get("capture_scenes",False))
    ttk.Checkbutton(rules, text="保存进程告警现场（含相关 TCP 地址，最多 7 天或 300 份）",
                    variable=capture).grid(row=1,column=0,columnspan=2,sticky="w",padx=7,pady=4)
    switches = {}
    for i,(code,rule) in enumerate(RULES.items()):
        switches[code] = tk.BooleanVar(value=code not in options["disabled_rules"])
        ttk.Checkbutton(rules, text=f"{code}   {rule.title}", variable=switches[code]).grid(
            row=2+i//2,column=i%2,sticky="w",padx=7,pady=2)
    ttk.Label(wrap, text="移除目录和停用规则不会删除原文件、固定基准或历史告警。").grid(row=7,sticky="w",pady=10)

    def save():
        try:
            new = dict(options, windows_audit=audit_enabled.get(), capture_scenes=capture.get(),
                       watch_dirs=list(box.get(0,tk.END)), interval=int(interval.get()), login_threshold=int(login.get()),
                       burst_threshold=int(threshold.get()),
                       disabled_rules=[code for code,v in switches.items() if not v.get()])
            if not messagebox.askokcancel("保存设置",f"将监控 {len(new['watch_dirs'])} 个目录，"
                                         f"停用 {len(new['disabled_rules'])} 条规则。下次启动生效。",parent=app):
                return
            commit(base, original, new)
        except (ValueError, RuntimeError, OSError) as exc:
            messagebox.showerror("未保存",str(exc),parent=app)
            return
        messagebox.showinfo("设置已保存","双击 Start.bat 重新启动采集。",parent=app)
        app.destroy()

    actions = ttk.Frame(wrap)
    actions.grid(row=8,sticky="e")
    ttk.Button(actions,text="取消",command=app.destroy).pack(side="left",padx=8)
    ttk.Button(actions,text="检查并保存",command=save).pack(side="left")
    app.mainloop()


if __name__ == "__main__":
    try:
        window(Path(__file__).resolve().parent)
    except ImportError:
        sys.exit("当前 Python 没有 tkinter 组件。可以按 README 直接编辑 config.json。")
    except (ValueError, OSError, RuntimeError) as exc:
        sys.exit(f"设置无法打开，请检查 config.json。\n{exc}")
