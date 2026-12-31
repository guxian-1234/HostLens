"""Loopback-only interface. No directory serving, CORS or client-supplied commands."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
from hashlib import sha256
import json
from pathlib import Path
import secrets
import traceback

from .store import Conflict

UI = Path(__file__).resolve().parent / "ui"


def render(demo=None, nonce=""):
    seed = json.dumps(demo, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    document = ((UI / "index.html").read_text(encoding="utf8")
            .replace("/*STYLE*/", "\n".join((UI / name).read_text(encoding="utf8")
                         for name in ("style.css","research.css","changes.css","health.css","defense.css")))
            .replace("/*APP*/", "\n".join((UI / name).read_text(encoding="utf8")
                         for name in ("analysis.js","tree.js","scenes.js","lab.js","investigate.js","changes.js","health.js","defense.js","app.js")))
            .replace("__NONCE__", nonce)
            .replace("/*SEED*/null", seed))
    if demo is not None:
        script = document.split('<script nonce="' + nonce + '">', 1)[1].split("</script>", 1)[0]
        digest = base64.b64encode(sha256(script.encode("utf-8")).digest()).decode("ascii")
        policy = (f"default-src 'none'; connect-src 'none'; script-src 'sha256-{digest}'; "
                  "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'")
        document = document.replace("<title>", f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n<title>', 1)
    return document


class LocalServer(ThreadingHTTPServer):
    daemon_threads = False
    allow_reuse_address = False

    def __init__(self, monitor, port=0):
        super().__init__(("127.0.0.1", port), Handler)
        self.monitor = monitor
        self.host = "127.0.0.1:" + str(self.server_port)
        self.origin = "http://" + self.host
        self.token = secrets.token_urlsafe(32)
        self.url = self.origin + "/#" + self.token
        monitor.scanner.port = self.server_port

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(8)
        return sock, address


class Handler(BaseHTTPRequestHandler):
    server_version = "HostLens"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _reply(self, payload, status=200, nonce=None):
        html = nonce is not None
        raw = (payload if html else json.dumps(payload, separators=(",", ":"))).encode("utf8")
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        scripts = f"'nonce-{nonce}'" if html else "'none'"
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src {scripts}; style-src 'unsafe-inline'; "
                         "img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def _allowed(self, post=False):
        return (self.headers.get_all("Host") == [self.server.host] and
                self.headers.get_all("Origin", [] if post else [self.server.origin]) == [self.server.origin] and
                self.headers.get_all("Sec-Fetch-Site", ["none"]) in (["none"], ["same-origin"]))

    def _auth(self):
        tokens = self.headers.get_all("X-HostLens", [])
        return (len(tokens) == 1 and tokens[0].isascii() and
                secrets.compare_digest(tokens[0], self.server.token))

    def do_GET(self):
        if not self._allowed():
            return self._reply({"error": "仅限本机访问"}, 403)
        if self.path == "/":
            nonce = secrets.token_urlsafe(20)
            return self._reply(render(nonce=nonce), nonce=nonce)
        if not self._auth():
            return self._reply({"error": "请从启动终端重新打开完整链接"}, 403)
        if self.path == "/api/state":
            return self._reply(self.server.monitor.view(self.headers.get("X-HostLens-History")))
        return self._reply({"error": "路径不存在"}, 404)

    def do_POST(self):
        if not self._allowed(post=True) or not self._auth():
            return self._reply({"error": "访问被拒绝，请使用启动终端中的链接"}, 403)
        if (len(self.headers.get_all("Content-Type", [])) != 1 or
                self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers):
            return self._reply({"error": "仅接收 JSON"}, 415)
        try:
            sizes = self.headers.get_all("Content-Length", [])
            if len(sizes) != 1 or not sizes[0].isascii() or not sizes[0].isdecimal():
                return self._reply({"error": "无效的请求长度"}, 400)
            length = int(sizes[0])
            if length < 0 or length > 8192:
                return self._reply({"error": "请求大小超出限制"}, 413)
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("无效的请求")
            monitor = self.server.monitor
            if self.path == "/api/defense":
                return self._reply(monitor.defense.handle(data))
            if self.path == "/api/audit-replay":
                if data:
                    raise ValueError("仅允许回放内置合成日志")
                from .replay import summary
                return self._reply(summary())
            if self.path == "/api/watch-folder":
                if data:
                    raise ValueError("打开测试目录不接收任何参数")
                monitor.open_watch_folder()
                return self._reply({"ok": True})
            if self.path == "/api/health":
                if set(data) != {"hours"}:
                    raise ValueError("请指定健康记录时间范围")
                return self._reply(monitor.health_view(data["hours"]))
            if self.path == "/api/scenes":
                return self._reply(monitor.scene_view(data.get("ids")))
            if self.path == "/api/filelab":
                if data:
                    raise ValueError("隔离演练不接收路径或其他参数")
                from .filelab import exercise
                from .collect import is_link
                private = monitor.base / ".hostlens"
                if private.resolve() != private or is_link(private.lstat()):
                    raise ValueError("演练目录不能为链接")
                return self._reply(exercise(private))
            if self.path == "/api/lab":
                from .lab import experiments
                return self._reply(experiments(monitor.options["burst_threshold"]))
            if self.path == "/api/collect":
                return self._reply(dict(hits=monitor.sample()))
            if self.path == "/api/pin":
                return self._reply({"rev": monitor.set_pin(data)})
            if self.path == "/api/review":
                monitor.review(data)
                return self._reply({"ok": True})
            if self.path == "/api/exercise":
                if data:
                    raise ValueError("创建测试文件不接收任何参数")
                return self._reply(dict(name=monitor.exercise()))
            return self._reply({"error": "路径不存在"}, 404)
        except Conflict as exc:
            return self._reply({"error": str(exc)}, 409)
        except (json.JSONDecodeError, RecursionError, UnicodeError):
            return self._reply({"error": "无效的 JSON"}, 400)
        except ValueError as exc:
            return self._reply({"error": str(exc)}, 400)
        except Exception:
            traceback.print_exc()
            return self._reply({"error": "操作失败，详情见本地终端"}, 500)
