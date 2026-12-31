"""Exercise the native launch scripts and real Tk settings window on a Windows runner."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]


def check_settings():
    import tkinter as tk
    from tkinter import ttk
    import settings

    def descendants(parent):
        for item in parent.winfo_children():
            yield item
            yield from descendants(item)

    def inspect_and_cancel(app):
        app.update_idletasks()
        widgets = list(descendants(app))
        assert "HostLens" in app.title()
        assert len([w for w in widgets if isinstance(w, ttk.Checkbutton)]) >= 14
        buttons = {w.cget("text"): w for w in widgets if isinstance(w, ttk.Button)}
        assert "检查并保存" in buttons
        buttons["取消"].invoke()

    with tempfile.TemporaryDirectory(prefix="HostLens 设置 ") as tmp:
        base = Path(tmp).resolve()
        with patch.object(tk.Tk, "mainloop", inspect_and_cancel):
            settings.window(base)
        assert (base / "config.json").read_bytes() == (BASE / "hostlens/samples/default.json").read_bytes()
        assert not (base / ".hostlens/monitor.sqlite3").exists()


def main():
    if sys.platform != "win32":
        raise SystemExit("Run this smoke test on Windows.")
    sys.path.insert(0, str(BASE))
    from hostlens.protection_check import check_syntax
    check_syntax()
    check_settings()
    subprocess.run([sys.executable, "-I", "-X", "utf8", "bootstrap.py", "--check", "--no-browser"],
                   cwd=BASE, check=True, timeout=60)
    # --filelab, --lab and --replay never download packages or collect live telemetry.
    for mode in ("--filelab", "--lab", "--replay"):
        subprocess.run([os.environ["COMSPEC"], "/d", "/c", "Start.bat", mode],
                       cwd=BASE, stdin=subprocess.DEVNULL, check=True, timeout=60)
    print("Native Windows launchers and settings controls passed.")


if __name__ == "__main__":
    main()
