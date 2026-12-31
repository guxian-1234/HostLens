"""Synthetic, local-only regression tests for bounded, on-demand evidence."""
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from hostlens import scenes
from hostlens.service import Monitor, validate_config
from hostlens.store import Store
from hostlens.web import LocalServer
from run_lab import observations, replay_process, T

CONFIG = dict(interval=5,watch_dirs=[],disabled_rules=[],burst_threshold=8,capture_scenes=True)


class SceneTest(unittest.TestCase):
    def setUp(self):
        self.states=observations()
        self.store=Store(":memory:")
        self.addCleanup(self.store.close)
        self.db=self.store.db
        self.save(0)

    def save(self,i,**options):
        return self.store.record(self.states[i],[],True,dict(CONFIG,**options))

    def frames(self):
        ids=[e["id"] for e in self.store.events()]
        return scenes.read(self.db,ids)["frames"] if ids else []

    def test_group_multiple_hits_into_one_frame_and_read_only_selected_links(self):
        self.assertEqual(self.save(3),3)
        rows=self.store.events()
        self.assertEqual(len(rows),3)
        self.assertTrue(all(e["sceneCount"]==1 and "frames" not in e for e in rows))
        frames=self.frames()
        self.assertEqual(len(frames),1)
        self.assertEqual(len(frames[0]["eventIds"]),3)
        self.assertEqual(scenes.read(self.db,[1])["frames"][0]["eventIds"],[1])
        self.assertEqual(self.save(4),0)
        self.assertEqual(len(self.frames()),1)

    def test_process_exit_and_pid_reuse_across_reopen(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"测试.db"
            events, expected=replay_process(path)
            with closing(Store(path)) as second:
                data=scenes.read(second.db,[r["id"] for r in events])
                self.assertEqual(data,expected)
                self.assertEqual([f["tcpCount"] for f in data["frames"]],[0,1,2])
                self.assertEqual([f["childCount"] for f in data["frames"]],[0,0,1])
                self.assertNotIn("Editor.exe",str(data))
                self.assertEqual(second.db.execute("PRAGMA foreign_key_check").fetchall(),[])

    def test_recurrence_retains_independent_frames_under_single_alert(self):
        self.save(1)
        self.store.record(dict(self.states[0],at=T-254),[],True,CONFIG)
        self.states[1]["at"]=T-240
        self.states[1]["procs"][1]["rss"]=123456
        self.save(1)
        alerts=self.store.events()
        self.assertEqual((len(alerts),alerts[0]["hits"],alerts[0]["sceneCount"]),(1,2,2))
        self.assertEqual([f["process"]["rss"] for f in self.frames()],[8388608,123456])
        self.store.review(alerts[0]["id"],alerts[0]["rev"],"closed","核对")
        self.assertEqual(len(self.frames()),2)

    def test_unavailable_or_disabled_processes_never_create_frames(self):
        self.assertEqual(self.store.record(self.states[3],[],False,CONFIG),0)
        self.assertFalse(self.frames())
        self.assertEqual(self.save(3,capture_scenes=False),3)
        self.assertFalse(self.frames())
        self.assertEqual(self.save(4),0)
        self.assertFalse(self.frames())

    def test_no_backfill_for_old_configuration(self):
        old={k:v for k,v in CONFIG.items() if k!="capture_scenes"}
        self.store.record(self.states[1],[],True,old)
        self.assertNotIn("sceneCount",self.store.events()[0])
        self.assertEqual(self.frames(),[])

    def test_absent_birth_or_ambiguous_pid_is_not_an_identity(self):
        self.states[1]["procs"][1]["born"]=None
        self.assertEqual(self.save(1),1)
        self.assertFalse(self.frames())
        self.states[2]["procs"].append(dict(self.states[2]["procs"][1]))
        self.save(2)
        self.assertFalse(self.frames())

    def test_rules_disabled_and_absent_process(self):
        self.assertEqual(self.save(3,disabled_rules=list(scenes.CODES)),0)
        self.assertFalse(self.frames())
        self.store.record(dict(self.states[0],at=T-200),[],True,CONFIG)
        self.assertEqual(self.store.record(dict(self.states[3],procs=[],at=T-190),[],True,CONFIG),1)
        self.assertEqual(self.frames(),[])

    def test_projection_excludes_unrelated_data_and_private_fields(self):
        state=self.states[3]
        state["procs"][1].update(env="private env",cmdline="secret arg",username="secret person")
        state["procs"].append(dict(state["procs"][0],pid=8901,name="Unrelated.exe",path="private path"))
        state["conns"].append(dict(state["conns"][1],pid=8901,remote="private address"))
        self.save(3)
        data=json.dumps(self.frames())
        self.assertNotIn("private",data)
        self.assertNotIn("secret",data)
        self.assertNotIn("Unrelated",data)
        self.assertNotIn("path",data)
        self.assertIn("explorer.exe",data)
        self.assertIn("1.1.1.1:443",data)

    def test_limits_and_trigger_socket_first(self):
        state=self.states[3]
        for i in range(20):
            state["procs"].append(dict(state["procs"][2],pid=9000+i,name=f"child{i}"))
            state["conns"].append(dict(state["conns"][1],remote_ip="10.0.0.1",remote=f"10.0.0.1:{i}"))
        self.save(3)
        frame=self.frames()[0]
        self.assertEqual((frame["childCount"],len(frame["children"])),(21,6))
        self.assertEqual((frame["tcpCount"],len(frame["connections"])),(22,12))
        self.assertIn("1.1.1.1:443",str(frame["connections"]))
        self.assertIn("0.0.0.0:8080",str(frame["connections"]))

    def test_invalid_parent_and_child_birth_do_not_invent_edges(self):
        parent, app, child=self.states[3]["procs"]
        parent["born"]=app["born"]+1
        child["born"]=app["born"]-1
        self.save(3)
        self.assertFalse(self.frames()[0]["ancestors"])
        self.assertFalse(self.frames()[0]["children"])

    def test_cycle_and_same_pid_do_not_show_upstream_process(self):
        parent, app, _=self.states[3]["procs"]
        parent.update(ppid=app["pid"],born=app["born"])
        self.save(3)
        self.assertFalse(self.frames()[0]["ancestors"])
        self.assertFalse(self.frames()[0]["children"])

    def test_scene_insert_failure_rolls_back_and_next_sample_retries(self):
        original=scenes.capture
        def fail_after_insert(*args):
            original(*args)
            raise RuntimeError("rollback")
        with patch.object(scenes,"capture",fail_after_insert):
            with self.assertRaises(RuntimeError):
                self.save(3)
        self.assertEqual(self.store.events(),[])
        self.assertEqual(self.db.execute("SELECT count(*) FROM scenes").fetchone()[0],0)
        self.assertEqual(self.save(3),3)
        self.assertEqual(len(self.frames()),1)

    def test_age_count_and_page_retention(self):
        self.save(1)
        frame=self.db.execute("SELECT body FROM scenes").fetchone()[0]
        with self.db:
            for i in range(302):
                item=self.db.execute("INSERT INTO scenes(at,body) VALUES(?,?)",(T+i,frame))
                self.db.execute("INSERT INTO scene_links VALUES(?,?)",(1,item.lastrowid))
            scenes.prune(self.db,T+301)
        data=scenes.read(self.db,[1])
        self.assertEqual(data["total"],300)
        self.assertEqual(len(data["frames"]),60)
        self.assertEqual((data["frames"][0]["at"],data["frames"][-1]["at"]),(T+242,T+301))
        with self.db:
            scenes.prune(self.db,T+301+scenes.KEEP_SECONDS)
        self.assertEqual(len(self.frames()),1)
        with self.db:
            scenes.prune(self.db,T+302+scenes.KEEP_SECONDS)
        self.assertFalse(self.frames())
        self.assertEqual(self.store.events()[0]["status"],"open")
        self.assertEqual(self.db.execute("SELECT count(*) FROM scene_links").fetchone()[0],0)

    def test_cascade_waits_for_last_owner(self):
        self.save(3)
        with self.db:
            self.db.execute("DELETE FROM events WHERE id<3")
            scenes.prune(self.db,T)
            self.assertEqual(self.frames()[0]["eventIds"],[3])
            self.db.execute("DELETE FROM events")
            scenes.prune(self.db,T)
            self.assertEqual(self.db.execute("SELECT count(*) FROM scenes").fetchone()[0],0)

    def test_input_size_and_type_validation(self):
        for ids in [None,[],{},[1,1],[0],[-1],[True],["1"],[2**63],list(range(1,202))]:
            with self.assertRaises(ValueError):
                scenes.read(self.db,ids)
        self.assertEqual(scenes.read(self.db,[9999]),dict(frames=[],total=0))


class SceneHttpTest(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name).resolve()
        (base/".hostlens").mkdir()
        monitor=Monitor(base,dict(CONFIG,burst_threshold=45))
        self.addCleanup(monitor.close)
        samples=iter(observations())
        monitor.scanner.read=lambda:(dict(next(samples),windows=False,issues=[],files=[],startups=[]),[],True)
        for _ in range(7):
            monitor.sample()
        self.monitor=monitor
        self.server=LocalServer(monitor)
        self.addCleanup(self.server.server_close)
        worker=threading.Thread(target=self.server.serve_forever,kwargs=dict(poll_interval=.03),daemon=True)
        worker.start()
        self.addCleanup(self.server.shutdown)

    def request(self,route,data,**overrides):
        headers={"Host":self.server.host,"Origin":self.server.origin,"Content-Type":"application/json",
                 "X-HostLens":self.server.token}
        headers.update(overrides)
        with closing(HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)) as c:
            c.request("POST","/api/"+route,body=json.dumps(data),headers=headers)
            result=c.getresponse()
            return result.status,json.loads(result.read())

    def test_on_demand_history_and_no_writes(self):
        snap=self.monitor.view()
        self.assertNotIn("frames",snap)
        self.assertNotIn("lab",snap)
        self.assertEqual([e["sceneCount"] for e in snap["events"]],[1,1,1])
        status, data=self.request("scenes",{"ids":[1,2,3]})
        self.assertEqual((status,data["total"]),(200,3))
        self.assertEqual(data["frames"][0]["process"]["name"],"UpdateHelper.exe")
        self.assertEqual(snap["procs"][-1]["name"],"Editor.exe")
        status, lab=self.request("lab",{})
        self.assertEqual((status,len(lab["WIN-01"]["rows"])),(200,12))
        self.assertEqual(lab["FIM-02"]["thresholds"][-1],45)
        self.assertEqual(self.monitor.view()["historyTag"],snap["historyTag"])

    def test_health_endpoint_is_aggregate_only(self):
        before=self.monitor.view()["historyTag"]
        for h, count in ((1,60),(24,24)):
            status,reply=self.request("health",{"hours":h})
            self.assertEqual((status,len(reply["slots"])),(200,count))
            self.assertNotIn("Editor.exe",str(reply))
            self.assertNotIn("UpdateHelper",str(reply))
            self.assertNotIn("tcpCount",str(reply))
        self.assertEqual(before,self.monitor.view()["historyTag"])

    def test_health_endpoint_rejects_non_numeric_or_unexpected_keys(self):
        for bad in [dict(hours=True),dict(hours="1"),dict(hours=48),{},dict(hours=1,path="unused")]:
            self.assertEqual(self.request("health",bad)[0],400)

    def test_requests_must_be_authorized_and_have_valid_ids(self):
        for path in ["scenes","lab","health"]:
            self.assertEqual(self.request(path,{},Origin="null")[0],403)
            self.assertEqual(self.request(path,{},**{"X-HostLens":"other"})[0],403)
        for ids in [[],[False],[1,1],"1"]:
            self.assertEqual(self.request("scenes",dict(ids=ids))[0],400)
        self.assertEqual(self.request("scenes",dict(ids=[999]))[1]["frames"],[])


if __name__ == "__main__":
    unittest.main()
