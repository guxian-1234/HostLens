"""Only synthetic observations. Simulate intermittent readers and batched delivery."""
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hostlens import audit
from hostlens.replay import SAMPLE_TIME, FIXTURE
from hostlens.scenario import observations
from hostlens.store import Store

CFG = dict(disabled_rules=[], burst_threshold=8, capture_scenes=True)


class ReadersTest(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.frames = observations()

    def save(self, n, *errors, **extra):
        state = dict(self.frames[n], readErrors=list(errors), **extra)
        return self.store.record(state, [], not errors, CFG)

    def test_tcp_error_does_not_hide_a_short_process(self):
        self.assertEqual([self.save(0), self.save(3, "tcp"), self.save(5)], [0, 1, 0])
        event, = self.store.events()
        self.assertEqual(event["rule"], "PROC-01")
        self.assertNotIn("sceneCount", event)  # No complete network evidence.

    def test_recovery_does_not_reissue_observed_process(self):
        self.save(0)
        self.assertEqual(self.save(1, "tcp"), 1)
        self.assertEqual(self.save(3), 2)
        self.assertEqual({e["rule"]: e["hits"] for e in self.store.events()},
                         {"PROC-01": 1, "NET-01": 1, "COR-01": 1})

    def test_first_tcp_view_still_baselines_listeners(self):
        self.save(0, "tcp")
        self.assertEqual(self.save(3), 2)
        self.assertEqual({e["rule"] for e in self.store.events()}, {"PROC-01", "COR-01"})

    def test_old_connection_is_not_new_after_failed_query(self):
        self.save(3)
        self.save(4, "tcp", conns=[])
        self.assertEqual(self.save(4), 0)

    def test_process_failure_does_not_attach_partial_data_to_sockets(self):
        self.save(0)
        self.assertEqual(self.save(3, "process"), 0)
        self.assertEqual(self.save(3, "process", "tcp"), 0)
        self.assertEqual(self.save(3), 3)

    def obscure(self, n, **kw):
        procs = [dict(p, path="", temp=False) if p["pid"] == 6480 else p for p in self.frames[n]["procs"]]
        return self.save(n, procs=procs, partial=1, **kw)

    def test_hidden_path_does_not_create_three_repeats(self):
        self.save(0)
        self.assertEqual(self.save(3), 3)
        self.assertEqual(self.obscure(4), 0)
        self.assertEqual(self.save(4), 0)
        self.assertEqual([row["hits"] for row in self.store.events()], [1, 1, 1])

    def test_disappeared_connection_can_trigger_again(self):
        self.save(0)
        self.save(3)
        self.obscure(4, conns=self.frames[2]["conns"])
        self.assertEqual(self.save(4), 1)
        self.assertEqual(next(e["hits"] for e in self.store.events() if e["rule"] == "COR-01"), 2)

    def test_reused_pid_does_not_inherit_unreadable_path(self):
        self.save(0)
        self.save(1)
        self.obscure(6)
        self.assertEqual(self.save(1), 1)

    def test_rollback_does_not_advance_independent_baselines(self):
        self.save(0)
        with patch.object(self.store, "_insert", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.save(1, "tcp")
        self.assertEqual(self.save(1, "tcp"), 1)


class LateLogsTest(unittest.TestCase):
    def setUp(self):
        self.rows = sorted([r for r in audit.parse_xml(FIXTURE.read_bytes(), b"fixture")[0]
                            if r["eid"] == 4625], key=lambda r: r["record"])
        self.db = Store(":memory:")
        self.addCleanup(self.db.close)

    def ingest(self, rows, db=None, disabled=False):
        return (db or self.db).record(dict(at=SAMPLE_TIME, procs=[], conns=[]), [], True,
                                     dict(CFG, disabled_rules=["WIN-01"] if disabled else []), rows)

    def test_first_arrives_last_and_replay_is_idempotent(self):
        self.assertEqual(self.ingest(self.rows[1:5]), 0)
        self.assertEqual(self.ingest(self.rows[:1]), 1)
        self.assertEqual(self.ingest(self.rows), 0)
        event, = self.db.events()
        self.assertEqual(event["evidence"]["近期记录"], "7401、7402、7403、7404、7405")
        self.assertIn("补录说明", event["evidence"])
        self.assertEqual(event["at"], self.rows[4]["at"])
        self.assertEqual(event["hits"], 1)

    def test_nearby_existing_alert_suppresses_late_duplicate(self):
        self.assertEqual(self.ingest(self.rows[1:]), 1)
        self.assertEqual(self.ingest(self.rows[:1]), 0)
        self.assertEqual(self.db.events()[0]["evidence"]["记录编号"], 7406)

    def test_record_number_breaks_ties_in_the_same_second(self):
        rows = [dict(r, at=SAMPLE_TIME) for r in self.rows]
        self.ingest(rows[1:5])
        self.assertEqual(self.ingest(rows[:1]), 1)
        self.assertEqual(self.db.events()[0]["evidence"]["记录编号"], 7405)

    def test_window_edge_and_different_group(self):
        t = SAMPLE_TIME
        rows = [dict(r, at=t+(i-4)*10) for i,r in enumerate(self.rows[:5])]
        for extra, expected in [(dict(at=t-301), 0), (dict(at=t-300, source="other"), 0), (dict(at=t-300), 1)]:
            with self.subTest(extra=extra), closing(Store(":memory:")) as db:
                self.ingest(rows[1:5], db=db)
                self.assertEqual(self.ingest([dict(rows[0], **extra)], db=db), expected)

    def test_disabled_rows_alone_do_not_trigger_on_replay(self):
        self.assertEqual(self.ingest(self.rows, disabled=True), 0)
        self.assertEqual(self.ingest(self.rows), 0)
        self.assertEqual(self.db.events(), [])

    def test_late_row_retried_after_failed_commit(self):
        self.ingest(self.rows[1:5])
        with patch.object(self.db, "_insert", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.ingest(self.rows[:1])
        self.assertEqual(self.ingest(self.rows[:1]), 1)
        self.assertEqual(sum(r["signaled"] for r in audit.recent(self.db.db)), 1)

    def test_backfill_across_restarts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"fixture.sqlite"
            with closing(Store(path)) as first:
                self.ingest(self.rows[1:5], db=first)
            with closing(Store(path)) as second:
                self.assertEqual(self.ingest(self.rows[:1], db=second), 1)
            with closing(Store(path)) as third:
                self.assertEqual(self.ingest(self.rows, db=third), 0)
                self.assertEqual(len(third.events()), 1)
