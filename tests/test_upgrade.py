"""HostLens 1.1 reference, transaction, upgrade and local settings tests."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hostlens.collect import Scope
from hostlens.pins import list_pins, recent_actions, update_reference
from hostlens.rules import signals
from hostlens.service import Monitor, load_config, project_lock
from hostlens.store import Store, Conflict
from settings import commit


def sha(text):
    return sha256(text.encode()).hexdigest()


class ReferenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"state.sqlite3"
        self.store = Store(self.path)
        self.addCleanup(lambda:self.store.close())
        self.config = {"burst_threshold":2,"disabled_rules":[]}
        self.state = {"at":100,"procs":[],"conns":[]}
        self.scan({"a":"good"})
        self.rev = self.pin("good")

    def scan(self, files, restricted=False):
        self.state["at"] += 1
        self.scope = Scope("files","watch",{k:sha(v) for k,v in files.items()},
                           issues=["unreadable"] if restricted else [])
        return self.store.record(self.state,[self.scope],True,self.config)

    def pin(self, version, rev=0):
        return update_reference(self.store.db,[self.scope],dict(path="a",sha=sha(version),operation="pin",rev=rev))

    def status(self):
        return list_pins(self.store.db,[self.scope])[0]

    def test_drift_then_review_still_not_restored(self):
        self.assertEqual(self.scan({"a":"other"}),1)
        event = self.store.events()[0]
        self.assertEqual(event["rule"],"FIM-03")
        self.assertEqual(event["evidence"]["基准摘要"],sha("good"))
        self.store.review(event["id"],event["rev"],"closed","examined")
        self.assertEqual(self.scan({"a":"other"}),0)
        self.assertEqual(self.status()["state"],"changed")
        self.assertEqual(self.status()["sha"],sha("good"))

    def test_return_to_original_and_future_drift(self):
        self.scan({"a":"v2"})
        self.assertEqual(self.scan({"a":"good"}),1)
        self.assertEqual(self.store.events()[0]["rule"],"FIM-01")
        self.assertEqual(self.status()["state"],"same")
        self.assertEqual(self.scan({"a":"v3"}),1)
        self.assertEqual(self.store.events()[0]["rule"],"FIM-03")

    def test_missing_only_after_complete_scan(self):
        self.assertEqual(self.scan({},True),0)
        self.assertEqual(self.status()["state"],"unknown")
        self.assertEqual(self.scan({}),1)
        self.assertEqual(self.status()["state"],"missing")
        self.assertEqual(self.scan({}),0)
        self.assertEqual(self.store.events()[0]["rule"],"FIM-03")

    def test_changed_while_stopped(self):
        self.store.close()
        self.store=Store(self.path)
        self.assertEqual(self.scan({"a":"offline-change"}),1)
        self.assertEqual(self.status()["state"],"changed")
        self.store.close()
        self.store=Store(self.path)
        self.assertEqual(self.scan({"a":"offline-change"}),0)

    def test_out_of_scope_is_not_missing(self):
        self.assertEqual(self.store.record(self.state,[],True,self.config),0)
        self.assertEqual(list_pins(self.store.db,[])[0]["state"],"outside")

    def test_stale_observation_and_stale_rev_rejected(self):
        self.scan({"a":"new"})
        with self.assertRaises(Conflict):
            self.pin("good",self.rev)
        with self.assertRaises(Conflict):
            self.pin("new",0)
        self.assertEqual(self.status()["sha"],sha("good"))
        self.assertEqual(len(recent_actions(self.store.db)),1)

    def test_confirm_then_unpin_retains_log_and_alert(self):
        self.scan({"a":"new"})
        rev2=self.pin("new",self.rev)
        self.assertEqual(self.status()["state"],"same")
        update_reference(self.store.db,[],dict(path="a",rev=rev2,operation="remove"))
        self.assertFalse(list_pins(self.store.db,[self.scope]))
        self.assertEqual([r["operation"] for r in recent_actions(self.store.db)],["remove","replace","pin"])
        self.assertEqual(self.store.events()[0]["rule"],"FIM-03")

    def test_arbitrary_path_and_system_file_cannot_be_pinned(self):
        with self.assertRaises(Conflict):
            update_reference(self.store.db,[self.scope],dict(path="../unseen",sha=sha("test"),rev=0,operation="pin"))
        system=Scope("hosts","system",{"hosts":sha("hosts")})
        with self.assertRaises(Conflict):
            update_reference(self.store.db,[system],dict(path="hosts",sha=sha("hosts"),rev=0,operation="pin"))

    def test_pinned_change_does_not_lose_batch_detection(self):
        self.assertEqual(self.scan({"a":"new","b":"new"}),3)
        self.assertCountEqual([e["rule"] for e in self.store.events()],["FIM-01","FIM-02","FIM-03"])

    def test_disabling_alert_preserves_comparison_and_normal_rule(self):
        self.config["disabled_rules"]=["FIM-03"]
        self.assertEqual(self.scan({"a":"change"}),1)
        self.assertEqual(self.status()["state"],"changed")
        self.assertEqual(self.store.events()[0]["rule"],"FIM-01")

    def test_rollback_does_not_accept_failed_observation(self):
        with patch.object(self.store,"_insert",side_effect=RuntimeError("simulated")):
            with self.assertRaises(RuntimeError):
                self.scan({"a":"unexpected"})
        self.assertEqual(self.scan({"a":"unexpected"}),1)
        self.assertEqual(self.store.events()[0]["rule"],"FIM-03")

    def test_batch_conflict_rolls_back_every_review(self):
        self.scan({"a":"new","b":"x"})
        items=[dict(id=e["id"],rev=e["rev"]) for e in self.store.events()]
        items[-1]["rev"]+=1
        with self.assertRaises(Conflict):
            self.store.review_many(items,"closed","investigated")
        self.assertTrue(all(e["status"]=="open" and not e["history"] for e in self.store.events()))

    def test_batch_update_and_audit(self):
        self.scan({"a":"new","b":"x"})
        items=[dict(id=e["id"],rev=e["rev"]) for e in self.store.events()]
        self.store.review_many(items,"false","expected")
        self.assertTrue(all(e["rev"]==2 and e["history"][0]["note"]=="expected" for e in self.store.events()))

    def test_batch_rejects_empty_duplicate_and_invalid_ids(self):
        for rows in [[],[{"id":1,"rev":1}]*2,[None], [{"id":True,"rev":1}],
                     [{"id":i+1,"rev":1} for i in range(31)]]:
            with self.assertRaises(ValueError):
                self.store.review_many(rows,"closed","x")


class CompatibilityTest(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name).resolve()
        (self.base/"watch").mkdir()
        (self.base/".hostlens").mkdir()
        self.cfg=dict(interval=5,watch_dirs=["watch"],burst_threshold=8,disabled_rules=[])
        self.raw=json.dumps(self.cfg).encode()
        self.path=self.base/"config.json"
        self.path.write_bytes(self.raw)

    def test_safe_config_save_and_validation(self):
        new=dict(self.cfg,watch_dirs=["watch","课程资料"],interval=10)
        commit(self.base,self.raw,new)
        self.assertEqual(load_config(self.base)["interval"],10)
        self.assertEqual(json.loads(self.path.read_bytes()),new)
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):
            commit(self.base,before,dict(new,watch_dirs=["watch","watch/child"]))
        self.assertEqual(self.path.read_bytes(),before)

    def test_settings_do_not_race_monitor_or_clobber_edits(self):
        with project_lock(self.base/".hostlens"):
            with self.assertRaises(RuntimeError):
                commit(self.base,self.raw,self.cfg)
        self.path.write_bytes(self.raw+b" ")
        with self.assertRaises(ValueError):
            commit(self.base,self.raw,self.cfg)
        self.assertEqual(self.path.read_bytes(),self.raw+b" ")

    def test_monitor_rechecks_file_before_accepting_digest(self):
        path=self.base/"watch"/"demo.txt"
        path.write_bytes(b"original")
        m=Monitor(self.base,load_config(self.base))
        self.addCleanup(m.close)
        m.scanner.hosts=self.base/"no-hosts"
        m.sample()
        path.write_bytes(b"changed")
        with self.assertRaises(Conflict):
            m.set_pin(dict(path=str(path),operation="pin",sha=sha("original"),rev=0))
        self.assertEqual(m.view()["pins"],[])
        self.assertEqual(path.read_bytes(),b"changed")

    def test_existing_v1_tables_remain_readable(self):
        path=self.base/"v1.sqlite"
        db=sqlite3.connect(path)
        db.executescript("""
          CREATE TABLE baseline(kind TEXT,scope TEXT,content TEXT,PRIMARY KEY(kind,scope));
          CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,first INTEGER NOT NULL,
            at INTEGER NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',
            hits INTEGER NOT NULL DEFAULT 1,rev INTEGER NOT NULL DEFAULT 1);
          CREATE TABLE review(id INTEGER PRIMARY KEY,event_id INTEGER NOT NULL REFERENCES events(id)
            ON DELETE CASCADE,at INTEGER NOT NULL,status TEXT NOT NULL,note TEXT NOT NULL);
          INSERT INTO baseline VALUES('files','watch','{"old":"original"}');
          INSERT INTO events(first,at,payload,status) VALUES(100,100,'{"rule":"FIM-01","object":"old"}','closed');
          INSERT INTO review(event_id,at,status,note) VALUES(1,110,'closed','v1 note');
        """)
        db.commit()
        db.close()
        s=Store(path)
        self.addCleanup(s.close)
        self.assertEqual(s.events()[0]["history"][0]["note"],"v1 note")
        self.assertEqual(s.record(dict(at=150,procs=[],conns=[]),[Scope("files","watch",{"old":"new"})],True,self.cfg),1)
        self.assertEqual(s.events()[0]["evidence"]["上次摘要"],"original")
        self.assertFalse(list_pins(s.db,[]))

    def test_parent_reused_pid_and_new_process_instance(self):
        p=dict(name="test",pid=7,ppid=9,born=10,temp=True,path="/tmp/test")
        parent=dict(name="other",pid=9,ppid=1,born=12,temp=False,path="/bin/other")
        row=dict(name="test",pid=7,state="LISTEN",local_ip="0.0.0.0",local="0.0.0.0:9999")
        before=signals([p,parent],[row])
        self.assertTrue(all("父进程名称" not in e["evidence"] for e in before.values()))
        after=signals([dict(p,born=20),parent],[row])
        self.assertTrue(set(before).isdisjoint(set(after)))
        self.assertTrue(all(e["evidence"]["父进程名称"]=="other" for e in after.values()))
