"""Replay the Windows Security reader on synthetic data only, on every platform."""
from contextlib import closing
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from hostlens import audit
from hostlens.rules import catalog
from hostlens.service import Monitor, validate_config
from hostlens.store import Store
from replay_audit import FIXTURE, SAMPLE_TIME as NOW, replay


RAW = FIXTURE.read_bytes()
KEY = b"example-test-key"
CONFIG = dict(disabled_rules=[], burst_threshold=8, interval=5, watch_dirs=[])
STATE = dict(at=NOW, procs=[], conns=[])


def failures(times, start=1, **changes):
    rows = []
    for i, t in enumerate(times, start=start):
        at = NOW + t
        row = dict(uid=f"4625-{i}-{at}", eid=4625, record=i, at=at,
                   subject="A", source="B", logon="3")
        rows.append(dict(row, **changes))
    return rows


class ProjectionTest(unittest.TestCase):
    def test_fixture_counts_and_dedupe(self):
        events, raw = replay()
        self.assertEqual((len(raw), len(events)), (9, 4))
        self.assertEqual(sum(r["signaled"] for r in raw), 4)
        self.assertEqual({e["rule"] for e in events}, set(audit.RULE_IDS.values()))
        self.assertEqual(next(e for e in events if e["rule"] == "WIN-01")["evidence"]["失败次数"], 5)

    def test_alias_projection_and_sid_join(self):
        rows, skipped = audit.parse_xml(RAW, KEY)
        self.assertEqual(skipped, 0)
        identity = [r["subject"] for r in rows if r["eid"] in (4720, 4732)]
        self.assertEqual(len(identity), 2)
        self.assertTrue(identity[0].startswith("身份-"))
        self.assertEqual(identity[0], identity[1])
        events, raw = replay()
        saved = json.dumps([rows, events, raw], ensure_ascii=False)
        for fragment in ["ExampleMember", "SampleStudent", "SAMPLE-PC", "192.0.2.42", "S-1-5-21", "EventData"]:
            self.assertNotIn(fragment, saved)
        self.assertEqual(audit.alias(KEY,"账号","Me"), audit.alias(KEY,"账号","me"))
        self.assertNotEqual(audit.alias(KEY,"账号","Me"), audit.alias(b"test2","账号","me"))

    def test_other_local_groups_do_not_raise_admin_alert(self):
        data = RAW.replace(audit.ADMIN_GROUP.encode(), b"S-1-5-32-545")
        rows, skipped = audit.parse_xml(data, KEY)
        self.assertEqual((len(rows), skipped), (8, 0))
        self.assertNotIn(4732, [r["eid"] for r in rows])

    def test_encoding_precision_and_timezones(self):
        expected = audit.parse_xml(RAW, KEY)
        for fmt in ["utf-8-sig", "utf-16", "utf-16-le"]:
            self.assertEqual(audit.parse_xml(RAW.decode().encode(fmt), KEY), expected)
        self.assertEqual(audit.parse_time("2026-12-25T16:42:08.9876543+08:00"), NOW)
        self.assertEqual(audit.parse_time("2026-12-25T08:42:08Z"), NOW)
        with self.assertRaises(ValueError):
            audit.parse_time("2026-12-25T08:42:08")

    def test_isolate_invalid_records_and_unknown_ids(self):
        for old, new in [(b">Security<", b">Application<"),(b"Microsoft-Windows-Eventlog",b"Unknown"),
                         (b">7400<", b">-9<"), (b"2026-12-25T", b"missing-")]:
            rows, skipped = audit.parse_xml(RAW.replace(old, new, 1), KEY)
            self.assertEqual((len(rows), skipped), (8, 1))
        rows, skipped = audit.parse_xml(RAW.replace(b">1102<", b">9999<", 1), KEY)
        self.assertEqual((len(rows), skipped), (8, 0))

    def test_empty_and_invalid_or_oversized_input(self):
        self.assertEqual(audit.parse_xml(b"", KEY), ([],0))
        for data in (b"<Event/>", b"<Events", b"<!DOCTYPE Events><Events/>", b"x"*(8*1024*1024+1)):
            with self.assertRaises((ValueError, ET.ParseError)):
                audit.parse_xml(data, KEY)

    def test_query_limit_becomes_partial(self):
        event = ET.tostring(ET.fromstring(RAW)[0])
        bulk = b"<Events>" + event*(audit.LIMIT+1) + b"</Events>"
        reader = audit.SecurityReader(True, KEY, windows=True, read=lambda:bulk)
        self.assertEqual(len(reader.poll()), 256)
        self.assertEqual(reader.status["code"], "partial")


class AggregationTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)

    def step(self, rows, now=NOW, disabled=()):
        return self.store.record(dict(STATE,at=now), [], True,
                                 dict(CONFIG,disabled_rules=disabled), rows)

    def test_inclusive_boundary_across_samples_and_duplicates(self):
        rows = failures([-300,-110,-77,-5,0])
        self.assertEqual(self.step(rows[:4]), 0)
        self.assertEqual(self.step(rows[::-1]), 1)
        self.assertEqual(self.step(rows), 0)
        self.assertEqual(len(audit.recent(self.store.db)), 5)
        e = self.store.events()[0]
        self.assertEqual(e["evidence"]["窗口起点"], NOW-300)
        self.assertEqual(e["evidence"]["近期记录"], "1、2、3、4、5")

    def test_outside_window_and_missing_account(self):
        self.assertEqual(self.step(failures([-301,-3,-2,-1,0])), 0)
        self.assertEqual(self.step(failures([0]*5,10,subject="")), 0)

    def test_group_key_isolation_and_unknown_source_bucket(self):
        self.step(failures([-5,-4,-3,-2]))
        for n, attrs in enumerate([dict(subject="C"),dict(source="D"),dict(logon="2")], 12):
            self.assertEqual(self.step(failures([0],n,**attrs)), 0)
        self.assertEqual(self.step(failures([0]*5,20,source="")), 1)
        self.assertEqual(self.store.events()[0]["evidence"]["来源代号"], "未提供")

    def test_cooldown_and_fresh_window(self):
        self.assertEqual(self.step(failures([0]*6)), 1)
        self.assertEqual(self.step(failures([300]*5,10),NOW+300), 0)
        self.assertEqual(self.step(failures([301],20),NOW+301), 1)
        self.assertEqual(len(self.store.events()), 2)

    def test_disabled_rule_keeps_observations_without_retrospective_alert(self):
        items, _ = audit.parse_xml(RAW, KEY)
        self.assertEqual(self.step(items, disabled=["WIN-01","WIN-02"]), 2)
        self.assertEqual(self.step(items), 0)
        self.assertEqual(len(audit.recent(self.store.db)), 9)
        self.assertEqual({e["rule"] for e in self.store.events()}, {"WIN-03","WIN-04"})

    def test_stale_and_future_records_dropped(self):
        self.step(failures([-906,-300,6]))
        self.assertEqual([r["record"] for r in audit.recent(self.store.db)], [2])

    def test_retention_and_display_bound(self):
        self.step(failures([0]*2002,subject=""))
        self.assertEqual(len(audit.recent(self.store.db)), 200)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM audit_events").fetchone()[0], 2000)
        self.step([], NOW+86401)
        self.assertEqual(audit.recent(self.store.db), [])

    def test_transaction_rolls_back_observations_and_retries(self):
        items, _ = audit.parse_xml(RAW,KEY)
        with patch.object(self.store, "_insert", side_effect=RuntimeError("storage fail")):
            with self.assertRaises(RuntimeError):
                self.step(items)
        self.assertEqual(audit.recent(self.store.db), [])
        self.assertEqual(self.step(items),4)

    def test_restart_reuses_database_key_and_deduplication(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"local.db"
            with closing(Store(path)) as one:
                key=audit.local_key(one.db)
                rows, _=audit.parse_xml(RAW,key)
                self.assertEqual(one.record(STATE,[],True,CONFIG,rows),4)
            with closing(Store(path)) as two:
                self.assertEqual(audit.local_key(two.db),key)
                self.assertEqual(two.record(STATE,[],True,CONFIG,rows),0)
                self.assertEqual(len(two.events()),4)


class ReaderTest(unittest.TestCase):
    def test_old_config_is_opt_in_and_type_is_strict(self):
        base=Path.cwd()
        self.assertFalse(validate_config(base,CONFIG).get("windows_audit",False))
        for v in (1,"true",None,[]):
            with self.assertRaises(ValueError):
                validate_config(base,dict(CONFIG,windows_audit=v))
        for windows,enabled,code in [(False,True,"unsupported"),(True,False,"off")]:
            read=Mock()
            reader=audit.SecurityReader(enabled,KEY,windows=windows,read=read)
            self.assertIsNone(reader.poll())
            self.assertEqual(reader.status["code"],code)
            read.assert_not_called()

    def test_retry_and_last_success(self):
        read=Mock(side_effect=[RAW,PermissionError("local name"),subprocess.TimeoutExpired("qe",4),b"bad",RAW])
        with patch.object(audit.time,"monotonic",return_value=0) as clock:
            reader=audit.SecurityReader(True,KEY,windows=True,read=read)
            self.assertEqual(len(reader.poll()),9)
            last=reader.status["success"]
            for t,code,expected in [(29,"ok",1),(30,"denied",2),(89,"denied",2),
                                     (90,"timeout",3),(150,"error",4),(210,"ok",5)]:
                clock.return_value=t
                reader.poll()
                self.assertEqual(reader.status["code"],code)
                self.assertEqual(read.call_count,expected)
                self.assertNotIn("local name",str(reader.status))
                if code!="ok":
                    self.assertEqual(reader.status["success"],last)

    def test_permission_error_keeps_other_samples_and_history(self):
        with TemporaryDirectory() as folder:
            base=Path(folder)
            (base/".hostlens").mkdir()
            with closing(Monitor(base,CONFIG)) as m:
                reader=Mock(side_effect=[PermissionError(),RAW])
                m.audit=audit.SecurityReader(True,KEY,windows=True,read=reader)
                m.scanner.read=lambda: (dict(STATE,windows=True,issues=[],files=[],startups=[]),[],True)
                self.assertEqual(m.sample(),0)
                first=m.view()
                self.assertEqual(first["audit"]["code"],"denied")
                self.assertIn("权限",first["issues"][0])
                self.assertEqual(len(first["samples"]),1)
                self.assertEqual(first["auditRows"],[])
                m.audit.next=0
                self.assertEqual(m.sample(),4)
                snap=m.view(first["historyTag"])
                self.assertEqual(len(snap["auditRows"]),9)
                self.assertIn("events",snap)
                slim=m.view(snap["historyTag"])
                self.assertTrue(slim["sameHistory"])
                self.assertNotIn("auditRows",slim)
                m.sample()
                self.assertTrue(m.view(snap["historyTag"])["sameHistory"])

    def test_fixed_read_command_and_permission_mapping(self):
        def system_dir(buf, length):
            buf.value = "TestSystemDir"
            return len(buf.value)
        win = Mock()
        win.kernel32.GetSystemDirectoryW.side_effect = system_dir
        with patch("ctypes.windll", win, create=True), \
                patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), \
                patch.object(subprocess, "run") as run:
            fake = run.return_value
            fake.returncode, fake.stdout = 0, RAW
            self.assertEqual(audit.read_security(), RAW)
            command=run.call_args.args[0]
            self.assertEqual(Path(command[0]), Path("TestSystemDir")/"wevtutil.exe")
            self.assertEqual(command[1:3], ["qe", "Security"])
            self.assertIn("/q:"+audit.QUERY,command)
            self.assertIn("/c:257",command)
            self.assertIn("/rd:true",command)
            self.assertFalse(run.call_args.kwargs["shell"])
            self.assertEqual(run.call_args.kwargs["timeout"],4)
            for code in (5, -2147024891):
                fake.returncode=code
                with self.assertRaises(PermissionError):
                    audit.read_security()
            fake.returncode=1
            with self.assertRaises(OSError):
                audit.read_security()

    def test_catalog_reflects_coverage(self):
        for platform, state, expected in [(False,"ok","仅 Windows"),(True,"off","日志已关闭"),
                                         (True,"denied","采集受限"),(True,"ok","已启用")]:
            rules=catalog([],platform,8,state)
            self.assertEqual(len(rules),14)
            self.assertEqual({r["state"] for r in rules if r["code"].startswith("WIN-")},{expected})


if __name__ == "__main__":
    unittest.main()
