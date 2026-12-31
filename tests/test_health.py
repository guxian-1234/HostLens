"""Coverage buckets, degraded sources, bounded data and transactional failure semantics."""
from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from hostlens import health
from hostlens.collect import Scope
from hostlens.service import Monitor
from hostlens.store import Store


T = 1710000000
OK = dict.fromkeys(health.CHANNELS, "ok")
STATE = dict(windows=True, audit=dict(code="ok"), partial=0, procs=[], conns=[], files=[], startups=[])
CONFIG = dict(disabled_rules=[], burst_threshold=8, watch_dirs=[], interval=5, windows_audit=False)


class ClassifyTest(unittest.TestCase):
    def test_linux_sources_and_disabled_directories(self):
        state = dict(STATE, windows=False, audit={"code":"unsupported"})
        status = health.classify(state, [Scope("hosts","h")], True)
        self.assertEqual(status, dict(OK, startup="unsupported", audit="unsupported", files="off"))

    def test_process_and_tcp_failure_limits_correlation(self):
        for key, other in (("process","tcp"),("tcp","process")):
            source = dict(STATE,readErrors=[key])
            status = health.classify(source, [], False)
            self.assertEqual(status[key], "failed")
            self.assertEqual(status[other], "limited")
        self.assertEqual(health.classify(dict(STATE,partial=7),[],True)["process"],"limited")

    def test_one_bad_folder_does_not_poison_other_sources(self):
        groups = [Scope("files","one"), Scope("files","two",issues=["private"]),
                  Scope("hosts","h"), Scope("startup","s")]
        self.assertEqual(health.classify(STATE,groups,True),dict(OK,files="limited"))

    def test_audit_states_are_not_a_binary_permission_flag(self):
        for raw, wanted in [("denied","failed"), ("off","off"),("partial","limited"),
                            ("unsupported","unsupported"),("timeout","failed"),("ok","ok")]:
            source = dict(STATE,audit={"code":raw})
            self.assertEqual(health.classify(source,[],True)["audit"],wanted)


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.store=Store(":memory:")
        self.addCleanup(self.store.close)
        self.db=self.store.db

    def test_blank_buckets_are_not_success(self):
        data=health.series(self.db,T,1)
        self.assertEqual(len(data["slots"]),60)
        self.assertEqual((data["attempts"],data["occupied"],data["peak"],data["mean"]),(0,0,None,None))
        self.assertEqual(data["slots"][0]["status"]["tcp"],"empty")

    def test_same_minute_has_worst_status_and_weighted_mean(self):
        health.add(self.db,T,OK,80)
        health.add(self.db,T+1,dict(OK,tcp="limited"),100)
        health.add(self.db,T+2,dict(OK,audit="failed"),130)
        health.add(self.db,T+60,OK,90)
        h=health.series(self.db,T+60,1)
        self.assertEqual(h["slots"][-2]["status"],dict(OK,tcp="limited",audit="failed"))
        self.assertEqual((h["mean"],h["peak"],h["constrained"],h["failures"]),(100,130,2,0))
        self.assertEqual((h["occupied"], h["attempts"]),(2,4))

    def test_clock_boundaries_and_no_future_minutes(self):
        for offset in (-3600,-3540,-60,0,60):
            health.add(self.db,T+offset,OK,10)
        h=health.series(self.db,T,1)
        self.assertEqual(h["attempts"],3)
        self.assertEqual(h["slots"][0]["at"],T-3540)
        self.assertEqual(health.series(self.db,T,24)["attempts"],4)

    def test_hourly_aggregation(self):
        t=T//3600*3600
        health.add(self.db,t-3600,OK,40)
        health.add(self.db,t-1,dict(OK,files="limited"),60)
        health.add(self.db,t,OK,80)
        h=health.series(self.db,t,24)
        self.assertEqual(len(h["slots"]),24)
        self.assertEqual((h["attempts"], h["occupied"],h["mean"]),(3,2,60))
        self.assertEqual(h["slots"][-2]["status"]["files"],"limited")

    def test_retention_and_rolling_clock(self):
        for i in range(1447):
            health.add(self.db,T+60*i,OK,1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sample_minutes").fetchone()[0],1440)
        health.add(self.db,T,OK,1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sample_minutes").fetchone()[0],1440)
        health.add(self.db,T+60*3000,OK,1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sample_minutes").fetchone()[0],1)

    def test_no_path_pid_address_or_issue_text_persisted(self):
        source=dict(STATE,procs=[{"pid":43210123,"path":"private-host-name"}])
        groups=[Scope("files","private-path",issues=["private-problem"])]
        health.add(self.db,T,health.classify(source,groups,True),77)
        for data in (json.dumps(health.series(self.db,T,1)), "\n".join(self.db.iterdump())):
            self.assertNotIn("private-",data)
            self.assertNotIn("43210123",data)

    def test_strict_query_types(self):
        for value in (True,0,2,-1,1.0,25,None,"24",[],{}):
            with self.assertRaises(ValueError):
                health.series(self.db,T,value)

    def test_fixture_has_exact_failure_and_gap_counts(self):
        report=health.fixture(T)["1"]
        self.assertEqual((report["occupied"],report["failures"],report["constrained"]),(57,1,10))


class MonitorHealthTest(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name).resolve()
        (self.base/".hostlens").mkdir()
        self.now=int(time.time())
        self.monitor=Monitor(self.base,CONFIG)
        self.addCleanup(self.monitor.close)
        self.groups=[Scope("hosts","driver"),Scope("files","demo")]
        self.monitor.scanner.read=lambda:(dict(STATE,at=self.now,windows=False,issues=[]),self.groups,True)

    def test_no_history_cache_churn(self):
        m=self.monitor
        m.sample()
        first=m.view()
        m.sample()
        cached=m.view(first["historyTag"])
        self.assertTrue(cached["sameHistory"])
        self.assertNotIn("events",cached)
        self.assertNotIn("slots",cached)
        self.assertEqual(m.health_view(1)["attempts"],2)
        self.groups[-1].items["text.txt"]="new"
        m.sample()
        self.assertFalse(m.view(first["historyTag"])["sameHistory"])

    def test_history_survives_restart(self):
        self.monitor.sample()
        self.monitor.close()
        # Close the restarted monitor before Windows removes the temporary database.
        with closing(Monitor(self.base,CONFIG)) as restarted:
            self.assertEqual(restarted.health_view(24)["attempts"],1)

    def test_collector_failure_keeps_last_snapshot(self):
        m=self.monitor
        m.sample()
        with patch.object(m.scanner,"read",side_effect=RuntimeError("private-name")):
            with self.assertRaises(RuntimeError):
                m.sample()
        self.assertTrue(m.view()["failure"])
        self.assertEqual(len(m.samples),1)
        data=m.health_view(1)
        self.assertEqual((data["attempts"],data["failures"]),(2,1))
        self.assertNotIn("private-name",str(data))
        m.sample()
        self.assertFalse(m.view()["failure"])

    def test_transaction_rolls_back_alerts_and_tracks_failed_attempt(self):
        m=self.monitor
        m.sample()
        self.groups[-1].items["x"]="b"
        with patch.object(m.store, "_insert", side_effect=RuntimeError("test rollback")):
            with self.assertRaises(RuntimeError):
                m.sample()
        self.assertFalse(m.store.events())
        self.assertEqual(m.health_view(1)["failures"],1)
        self.assertEqual(m.sample(),1)
        self.assertEqual(len(m.store.events()),1)
