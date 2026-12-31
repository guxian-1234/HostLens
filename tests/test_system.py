"""Integration tests use disposable files, a loopback server and synthetic registry values."""
from contextlib import nullcontext
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from hostlens.collect import file_scope, registry_scopes
from hostlens.service import Monitor, load_config, project_lock
from hostlens.web import LocalServer, render


class Project(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "watch"
        self.root.mkdir()
        (self.base / ".hostlens").mkdir()
        self.config = {"watch_dirs":["watch"], "disabled_rules":[], "interval":5, "burst_threshold":8}
        self.write_config()

    def write_config(self, **kw):
        (self.base / "config.json").write_text(json.dumps({**self.config, **kw}), encoding="utf-8")

    def monitor(self):
        item = Monitor(self.base, load_config(self.base))
        item.scanner.hosts = self.base / "fake-hosts"
        self.addCleanup(item.close)
        return item


class CollectTest(Project):
    def test_real_file_digest_no_plaintext(self):
        source = self.root/"作业.txt"
        source.write_bytes(b"sample content")
        group = file_scope(self.root)
        self.assertEqual(group.issues, [])
        self.assertEqual(group.items[str(source)], sha256(b"sample content").hexdigest())
        self.assertNotIn("sample content", repr(group))

    def test_same_size_edit_uses_digest(self):
        src = self.root/"same.txt"
        src.write_bytes(b"aaa")
        before = file_scope(self.root)
        src.write_bytes(b"bbb")
        self.assertNotEqual(before.items, file_scope(self.root).items)

    def test_missing_root_is_partial(self):
        self.assertTrue(file_scope(self.root / "missing").issues)

    def test_size_limit(self):
        (self.root/"large").write_bytes(b"abcdef")
        with patch("hostlens.collect.MAX_FILE", 3):
            group = file_scope(self.root)
            self.assertTrue(group.issues)
            self.assertEqual(group.items, {})

    def test_file_count_limit(self):
        for i in range(4):
            (self.root/str(i)).write_bytes(b"abc")
        with patch("hostlens.collect.MAX_FILES", 2):
            result = file_scope(self.root)
            self.assertEqual(len(result.rows), 2)
            self.assertTrue(result.issues)

    def test_skip_symlink(self):
        target = self.base/"outside.txt"
        target.write_text("outside",encoding="utf8")
        try:
            (self.root/"pointer").symlink_to(target)
        except (NotImplementedError, OSError):
            self.skipTest("Creating symbolic links is not permitted in this account")
        group = file_scope(self.root)
        self.assertTrue(group.issues)
        self.assertFalse(group.items)

    def test_registry_read_only_and_no_command_line(self):
        class Registry:
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ = 1, 2, 3

            @staticmethod
            def OpenKey(hive, key, _, mode):
                if mode != Registry.KEY_READ:
                    raise AssertionError("write access requested")
                if hive == Registry.HKEY_LOCAL_MACHINE:
                    raise PermissionError()
                if key.endswith("Once"):
                    raise FileNotFoundError()
                return nullcontext(key)

            @staticmethod
            def QueryInfoKey(key):
                return 0, 1, 0

            @staticmethod
            def EnumValue(key, i):
                return "Test", "secret arguments", 1

        groups = list(registry_scopes(Registry))
        self.assertEqual(len(groups), 4)
        self.assertNotIn("secret arguments", repr(groups))
        self.assertEqual(len(groups[0].items), 1)
        self.assertFalse(groups[1].issues)
        self.assertTrue(groups[2].issues)

    def test_invalid_options(self):
        for patch_config in [{"interval":1},{"interval":True},{"disabled_rules":["bad"]},
                             {"watch_dirs":["."]},{"watch_dirs":[".hostlens/logs"]},
                             {"watch_dirs":["watch","watch/sub"]},{"burst_threshold":0}]:
            self.write_config(**patch_config)
            with self.assertRaises(ValueError):
                load_config(self.base)

    def test_single_instance(self):
        with project_lock(self.base/".hostlens"):
            with self.assertRaises(RuntimeError):
                with project_lock(self.base/".hostlens"):
                    self.fail("lock acquired twice")

    def test_actual_modify_and_delete(self):
        target = self.root/"policy.txt"
        target.write_text("abc", encoding="utf8")
        m = self.monitor()
        m.sample()
        target.write_text("xyz", encoding="utf8")
        m.sample()
        m.sample()
        target.unlink()
        m.sample()
        alerts = [e for e in m.view()["events"] if e["rule"] == "FIM-01"]
        self.assertEqual([e["evidence"]["变化类型"] for e in alerts], ["删除","修改"])
        self.assertEqual(len(m.samples), 4)

    def test_no_exercise_when_rule_disabled(self):
        self.write_config(disabled_rules=["FIM-01"])
        m = self.monitor()
        with self.assertRaises(ValueError):
            m.exercise()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_watch_disabled_also_blocks_folder_open(self):
        for options in (dict(disabled_rules=["FIM-01"]), dict(watch_dirs=[])):
            self.write_config(**options)
            with self.subTest(options=options), patch('hostlens.service.os.startfile', create=True) as show:
                m = self.monitor()
                m.sample()
                self.assertIsNone(m.view()['sampleRoot'])
                with self.assertRaises(ValueError):
                    m.open_watch_folder()
                show.assert_not_called()

    def test_replaced_watch_does_not_open_or_create_files(self):
        m = self.monitor()
        outside = self.base / "another"
        outside.mkdir()
        self.root.rmdir()
        try:
            self.root.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("Directory links unavailable")
        with patch('hostlens.service.os.startfile', create=True) as show:
            for action in (m.open_watch_folder, m.exercise):
                with self.assertRaises(ValueError):
                    action()
            show.assert_not_called()
            self.assertFalse(list(outside.iterdir()))

    def test_missing_folder_and_unavailable_opener(self):
        m = self.monitor()
        with patch('hostlens.service.os.startfile', None, create=True):
            with self.assertRaisesRegex(ValueError, "复制"):
                m.open_watch_folder()
        with patch('hostlens.service.os.startfile', create=True, side_effect=OSError("private")):
            with self.assertRaisesRegex(ValueError, "未能打开") as error:
                m.open_watch_folder()
            self.assertNotIn("private", str(error.exception))
        self.root.rmdir()
        with patch('hostlens.service.os.startfile', create=True) as show:
            with self.assertRaises(ValueError):
                m.open_watch_folder()
            show.assert_not_called()

    def test_demo_policy_binds_the_exact_script_and_forbids_connections(self):
        import base64
        html=render({"text":"合成示例"})
        code=html.split('<script nonce="">',1)[1].split('</script>',1)[0]
        digest=base64.b64encode(sha256(code.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'",html)
        self.assertIn("connect-src 'none'",html)
        self.assertNotIn("connect-src 'none'",render())

    def test_offline_html_escapes_template_breakout(self):
        page = render({"object":"</script><script>bad()"})
        self.assertEqual(page.count("</script>"), 1)
        self.assertNotIn("<script>bad()", page)


class WebTest(Project):
    @classmethod
    def setUpClass(cls):
        cls.project = Project()
        cls.project.setUp()
        cls.addClassCleanup(cls.project.doCleanups)
        m = cls.project.monitor()
        cls.server = LocalServer(m)
        cls.addClassCleanup(cls.server.server_close)
        m.sample()
        cls.worker = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval":.05}, daemon=True)
        cls.worker.start()
        cls.addClassCleanup(cls.server.shutdown)

    def request(self, path="/api/state", method="GET", data=None, **set_headers):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {"Host":self.server.host, "Origin":self.server.origin,
                   "X-HostLens":self.server.token, "Content-Type":"application/json"}
        headers.update(set_headers)
        try:
            conn.request(method, path, data, headers)
            res = conn.getresponse()
            return res.status, res.read().decode("utf8"), dict(res.getheaders())
        finally:
            conn.close()

    def test_loopback_and_headers(self):
        status, html, headers = self.request("/")
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertNotIn(self.server.token, html)
        self.assertIn("const seed = null", html)

    def test_reject_ambiguous_headers(self):
        for name, val, expected in [("Origin",self.server.origin,403),
                                    ("X-HostLens",self.server.token,403),
                                    ("Content-Length","2",400), ("Content-Type","application/json",415)]:
            conn=HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            try:
                conn.putrequest("POST","/api/collect")
                conn.putheader("Origin",self.server.origin)
                conn.putheader("X-HostLens",self.server.token)
                conn.putheader("Content-Length","2")
                conn.putheader("Content-Type","application/json")
                conn.putheader(name,val)
                conn.endheaders(b"{}")
                self.assertEqual(conn.getresponse().status,expected)
            finally:
                conn.close()

    def test_reject_wrong_token_and_host(self):
        for h in [{"Host":"example.invalid"},{"X-HostLens":"bad"},{"Sec-Fetch-Site":"cross-site"}]:
            self.assertEqual(self.request(**h)[0], 403)
        self.assertEqual(self.request("/.hostlens/monitor.sqlite3")[0],404)

    def test_reject_cross_origin_write(self):
        self.assertEqual(self.request("/api/exercise","POST","{}", Origin="https://example.invalid")[0],403)
        self.assertEqual(self.request("/api/exercise","POST","{}", Origin="null")[0],403)

    def test_trial_is_identical_without_real_reads_or_history_changes(self):
        before = json.loads(self.request()[1])
        with patch("hostlens.audit.read_security",side_effect=AssertionError), \
                patch.object(self.server.monitor.audit,"poll",side_effect=AssertionError):
            first = self.request("/api/audit-replay", "POST", "{}")
            second = self.request("/api/audit-replay", "POST", "{}")
        self.assertEqual(first[0], 200)
        self.assertEqual(first[1], second[1])
        result = json.loads(first[1])
        self.assertEqual(set(result), {"source", "records", "first", "second", "rules"})
        self.assertEqual(result["source"], "synthetic")
        self.assertEqual((result["records"],result["first"],result["second"]), (9,4,0))
        self.assertEqual([item["eid"] for item in result["rules"]], [4625,4720,4732,1102])
        self.assertTrue(all(set(item)=={"code","eid","title"} for item in result["rules"]))
        self.assertEqual(json.loads(self.request()[1]), before)

    def test_new_actions_are_same_origin_and_do_not_accept_input(self):
        with patch('hostlens.service.os.startfile', create=True) as show:
            for endpoint in ('/api/watch-folder','/api/audit-replay','/api/exercise'):
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(self.request(endpoint)[0],404)
                    self.assertEqual(self.request(endpoint,'POST','{}',Origin='null')[0],403)
                    self.assertEqual(self.request(endpoint,'POST','{}',**{'X-HostLens':'bad'})[0],403)
                    for payload in ('{"path":"other"}','{"xml":"source"}','[]','null'):
                        self.assertEqual(self.request(endpoint,'POST',payload)[0],400)
            show.assert_not_called()

    def test_opener_only_receives_local_watch_directory(self):
        info=json.loads(self.request()[1])
        self.assertEqual(info['sampleRoot'],str(self.project.root))
        with patch('hostlens.service.os.startfile',create=True) as show:
            status, body, _ = self.request('/api/watch-folder','POST','{}')
            self.assertEqual((status,json.loads(body)),(200,{'ok':True}))
            show.assert_called_once_with(str(self.project.root),'open')

    def test_reject_invalid_content(self):
        self.assertEqual(self.request("/api/review","POST","{}",**{"Content-Type":"text/plain"})[0],415)
        self.assertEqual(self.request("/api/review","POST","x"*9000)[0],413)
        self.assertEqual(self.request("/api/review","POST","{")[0],400)
        self.assertEqual(self.request("/api/review","POST","{}")[0],400)

    def test_live_file_alert_review_and_conflict(self):
        status, reply, _ = self.request("/api/exercise","POST","{}")
        self.assertEqual(status, 200)
        name = json.loads(reply)["name"]
        self.assertTrue((self.project.root / name).is_file())
        state = json.loads(self.request()[1])
        event = next(e for e in state["events"] if e["object"] == name)
        self.assertEqual(event["rule"], "FIM-01")
        data = json.dumps(dict(id=event["id"], rev=event["rev"], status="closed", note="verified"))
        self.assertEqual(self.request("/api/review","POST",data)[0],200)
        self.assertEqual(self.request("/api/review","POST",data)[0],409)
        self.assertEqual(self.request("/api/collect","POST","{}")[0],200)
        state = json.loads(self.request()[1])
        matches = [e for e in state["events"] if e["object"] == name]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["status"], "closed")
        self.assertEqual(matches[0]["history"][0]["note"], "verified")


    def test_file_drill_uses_no_live_history_and_rejects_options(self):
        state=json.loads(self.request()[1])
        before=sorted(self.project.root.iterdir())
        self.assertEqual(self.request("/api/filelab","POST","{}",Origin="null")[0],403)
        self.assertEqual(self.request("/api/filelab","POST","{}",**{"X-HostLens":"wrong"})[0],403)
        self.assertEqual(self.request("/api/filelab","POST",'{"path":"watch"}')[0],400)
        self.assertEqual(self.request("/api/filelab")[0],404)
        status, raw, _=self.request("/api/filelab","POST","{}")
        self.assertEqual(status,200)
        self.assertEqual(json.loads(raw)["passed"],6)
        self.assertNotIn(str(self.project.base),raw)
        self.assertEqual(before,sorted(self.project.root.iterdir()))
        self.assertFalse(list((self.project.base/".hostlens").glob("hostlens-files-*")))
        self.assertEqual(state,json.loads(self.request()[1]))

    def test_real_template_change_scoped_review_and_conflict(self):
        paths=[self.project.root / ("fixture-%d.txt" % i) for i in range(3)]
        for i,path in enumerate(paths):
            path.write_bytes(("lesson-%d" % i).encode())
        self.assertEqual(self.request("/api/collect","POST","{}")[0],200)
        for path in paths:
            path.write_bytes(b"template for tests")
        self.assertEqual(self.request("/api/collect","POST","{}")[0],200)
        first=json.loads(self.request()[1])
        batch, prior=first["fileBatches"][:2]
        self.assertNotEqual(batch["id"],prior["id"])
        records=[e for e in first["events"] if e["id"] in batch["ids"]]
        self.assertEqual(sorted(e["rule"] for e in records),["FIM-01"]*3+["FIM-05"])
        items=[dict(id=e["id"],rev=e["rev"]) for e in records]
        def update():
            return self.request("/api/review","POST",json.dumps(dict(items=items,status="closed",note="模板已确认")))[0]
        items[-1]["rev"]+=1
        self.assertEqual(update(),409)
        self.assertEqual(first["events"],json.loads(self.request()[1])["events"])
        items[-1]["rev"]-=1
        self.assertEqual(update(),200)
        reviewed=json.loads(self.request()[1])
        self.assertTrue(all(e["history"][0]["note"]=="模板已确认"
                            for e in reviewed["events"] if e["id"] in batch["ids"]))
        self.assertTrue(all(e["status"]=="open" for e in reviewed["events"] if e["id"] in prior["ids"]))
        self.assertTrue(all(path.read_bytes()==b"template for tests" for path in paths))

    def test_history_tag_and_review_invalidation(self):
        name=json.loads(self.request("/api/exercise","POST","{}")[1])["name"]
        first=json.loads(self.request()[1])
        cache={"X-HostLens-History":first["historyTag"]}
        repeated=json.loads(self.request(**cache)[1])
        self.assertTrue(repeated["sameHistory"])
        self.assertNotIn("events",repeated)
        self.assertNotIn("fileBatches",repeated)
        self.assertTrue(first["fileBatches"])
        self.assertNotIn("pinLog",repeated)
        self.assertIn("procs",repeated)
        event=next(e for e in first["events"] if e["object"]==name)
        data=dict(id=event["id"],rev=event["rev"],status="closed",note="test")
        self.assertEqual(self.request("/api/review","POST",json.dumps(data))[0],200)
        final=json.loads(self.request(**cache)[1])
        self.assertFalse(final["sameHistory"])
        self.assertNotEqual(final["historyTag"],first["historyTag"])
        self.assertEqual(next(e["status"] for e in final["events"] if e["object"]==name),"closed")

    def test_pin_then_change_then_review_over_real_http(self):
        name=json.loads(self.request("/api/exercise","POST","{}")[1])["name"]
        first=json.loads(self.request()[1])
        f=next(row for row in first["files"] if row["name"]==name)
        payload=json.dumps({"operation":"pin","path":f["path"],"sha":f["sha"],"rev":0})
        self.assertEqual(self.request("/api/pin","POST",payload,Origin="null")[0],403)
        self.assertEqual(self.request("/api/pin","POST",payload)[0],200)
        self.assertEqual(self.request("/api/pin","POST",payload)[0],409)
        original=Path(f["path"]).read_bytes()
        Path(f["path"]).write_text("updated text",encoding="utf8")
        self.assertEqual(self.request("/api/collect","POST","{}")[0],200)
        view=json.loads(self.request()[1])
        self.assertEqual(view["pins"][0]["state"],"changed")
        events=[e for e in view["events"] if e["object"]==name]
        self.assertEqual([e["rule"] for e in events],["FIM-03","FIM-01"])
        request=dict(items=[dict(id=e["id"],rev=e["rev"]) for e in events],status="closed",note="checked")
        self.assertEqual(self.request("/api/review","POST",json.dumps(request))[0],200)
        final=json.loads(self.request()[1])
        self.assertEqual(final["pins"][0]["state"],"changed")
        self.assertTrue(all(e["status"]=="closed" for e in final["events"] if e["object"]==name))
        Path(f["path"]).write_bytes(original)
        self.request("/api/collect","POST","{}")
        self.assertEqual(json.loads(self.request()[1])["pins"][0]["state"],"same")


if __name__ == "__main__":
    unittest.main()
