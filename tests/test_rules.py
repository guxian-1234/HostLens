from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hostlens.collect import Scope
from hostlens.rules import diff, signals, temp_image
from hostlens.store import Conflict, Store


def proc(born=1, temp=True):
    return dict(name="demo", pid=7, born=born, ppid=1, temp=temp, path="/tmp/demo" if temp else "/bin/demo")


def socket_row(ip, port=80, state="LISTEN", pid=7):
    return dict(name="demo", pid=pid, state=state, local_ip=ip, local=f"{ip}:{port}",
                remote_ip=ip, remote=f"{ip}:{port}")


class RuleTests(unittest.TestCase):
    def test_temp_directory_has_component_boundaries(self):
        for path in (r"C:\Users\Demo\AppData\Local\Temp\a.exe", r"D:\WINDOWS\Temp\b.exe", "/tmp/a"):
            self.assertTrue(temp_image(path))
        for path in (r"C:\Windows\Templates\x", "/tmpdata/x", "/usr/temp/a", ""):
            self.assertFalse(temp_image(path))

    def test_local_listeners_are_excluded(self):
        ips = ["127.0.0.1", "::1", "::ffff:127.0.0.1", "127.1.2.3", "invalid"]
        self.assertEqual(signals([], [socket_row(i) for i in ips]), {})

    def test_wildcard_and_lan_listeners(self):
        items = signals([], [socket_row(i) for i in ("0.0.0.0", "::", "192.168.1.12")])
        self.assertEqual(len(items), 3)
        self.assertEqual({e["rule"] for e in items.values()}, {"NET-01"})

    def test_correlation_requires_same_pid_and_public_address(self):
        cases = [("1.1.1.1", 7, True), ("1.1.1.1", 8, False), ("10.0.0.1", 7, False),
                 ("::1", 7, False), ("::ffff:192.168.1.1", 7, False), ("239.0.0.1", 7, False)]
        for ip, pid, expected in cases:
            with self.subTest(ip=ip, pid=pid):
                rows = signals([proc()], [socket_row(ip, state="ESTABLISHED", pid=pid)])
                self.assertEqual(any(v["rule"] == "COR-01" for v in rows.values()), expected)
        self.assertFalse(signals([proc(temp=False)], [socket_row("1.1.1.1", state="ESTABLISHED")]))

    def test_process_identity_uses_birth_time(self):
        self.assertNotEqual(set(signals([proc(1)], [])), set(signals([proc(2)], [])))

    def test_baseline_and_unchanged_files(self):
        self.assertEqual(diff("files", "watch", None, {"x":"aa"}, True, 8), [])
        self.assertEqual(diff("files", "watch", {"x":"aa"}, {"x":"aa"}, True, 8), [])

    def test_add_modify_delete_and_exact_threshold(self):
        result = diff("files", "watch", {"a":"1", "b":"2"}, {"a":"3", "c":"4"}, True, 3)
        self.assertEqual([e["evidence"]["变化类型"] for e in result[:3]], ["修改","删除","新增"])
        self.assertEqual(result[3]["rule"], "FIM-02")
        self.assertEqual(result[3]["evidence"]["变化文件数"], 3)

    def test_incomplete_scan_does_not_infer_deletion(self):
        result = diff("files", "watch", {"a":"1", "b":"2"}, {"a":"3"}, False, 2)
        self.assertEqual([e["object"] for e in result], ["a"])

    def test_hosts_and_startup_have_dedicated_codes(self):
        for kind, code in (("hosts","SYS-01"), ("startup","RUN-01")):
            self.assertEqual(diff(kind, "abc", {}, {"x":"1"}, True, 2)[0]["rule"], code)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.path = Path(self.temp.name) / "db"
        self.store = Store(self.path)
        self.opts = {"burst_threshold":8, "disabled_rules":[]}
        self.s = {"at":100, "procs":[], "conns":[]}

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def save(self, files, issues=None):
        self.s["at"] += 1
        return self.store.record(self.s, [Scope("files","watch",files,issues=issues or [])], True, self.opts)

    def test_persist_baseline_across_restarts(self):
        self.save({"a":"0"})
        self.store.close()
        self.store = Store(self.path)
        self.assertEqual(self.save({"a":"1"}), 1)
        self.assertEqual(self.save({"a":"1"}), 0)

    def test_partial_scan_does_not_poison_previous_snapshot(self):
        self.save({"a":"1"})
        self.assertEqual(self.save({}, ["denied"]), 0)
        self.assertEqual(self.save({}), 1)
        self.assertEqual(self.store.events()[0]["evidence"]["变化类型"], "删除")

    def test_first_snapshot_only_correlated_signal(self):
        self.s.update(procs=[proc()], conns=[socket_row("1.1.1.1", state="ESTABLISHED"),socket_row("::")])
        self.assertEqual(self.save({}), 1)
        self.assertEqual(self.store.events()[0]["rule"], "COR-01")
        self.assertEqual(self.save({}), 0)

    def test_volatile_failure_does_not_reset_listeners(self):
        self.s["conns"] = [socket_row("0.0.0.0")]
        self.save({})
        self.store.record(dict(self.s, conns=[]), [], False, self.opts)
        self.assertEqual(self.save({}), 0)
        self.s["conns"].append(socket_row("0.0.0.0", 8080))
        self.assertEqual(self.save({}), 1)

    def test_merge_then_reopen_as_new_row_on_recurrence(self):
        self.save({})
        self.save({"a":"x"})
        self.save({})
        self.save({"a":"x"})
        event = self.store.events()[0]
        self.assertEqual(event["hits"], 2)
        self.store.review(event["id"], event["rev"], "closed", "checked")
        self.save({})
        self.save({"a":"x"})
        new = self.store.events()[0]
        self.assertNotEqual(event["id"], new["id"])
        self.assertEqual(new["hits"], 1)
        self.assertEqual(new["status"], "open")

    def test_no_merge_after_timeout(self):
        self.save({})
        self.save({"a":"x"})
        self.save({})
        self.s["at"] += 61
        self.save({"a":"x"})
        self.assertEqual(len(self.store.events()), 3)

    def test_review_conflict_and_audit(self):
        self.save({})
        self.save({"a":"x"})
        self.store.review(1, 1, "false", " expected ")
        with self.assertRaises(Conflict):
            self.store.review(1, 1, "closed", "stale")
        self.store.review(1, 2, "open", "recheck")
        item = self.store.events()[0]
        self.assertEqual([r["note"] for r in item["history"]], ["recheck","expected"])
        self.assertEqual(item["rev"], 3)

    def test_invalid_review(self):
        for args in [(1,1,"delete",""), (1,1,"false","x"*301), (True,1,"false",""), (1,0,"false","")]:
            with self.assertRaises(ValueError):
                self.store.review(*args)

    def test_disabled_rule_still_advances_baseline(self):
        self.save({})
        self.opts["disabled_rules"] = ["FIM-01"]
        self.assertEqual(self.save({"a":"x"}), 0)
        self.opts["disabled_rules"] = []
        self.assertEqual(self.save({"a":"x"}), 0)
        self.assertEqual(self.store.events(), [])

    def test_baseline_and_event_roll_back_together(self):
        self.save({})
        with patch.object(self.store,"_insert",side_effect=RuntimeError("simulated failure")):
            with self.assertRaises(RuntimeError):
                self.save({"a":"x"})
        self.assertEqual(self.save({"a":"x"}), 1)


if __name__ == "__main__":
    unittest.main()
