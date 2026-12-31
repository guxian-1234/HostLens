"""Compare threshold trials with the normal Store.record entry point."""
from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from hostlens import lab
from hostlens.collect import Scope
from hostlens.rules import catalog
from hostlens.service import validate_config
from hostlens.store import Store

BASE = dict(interval=5,watch_dirs=[],disabled_rules=[],burst_threshold=8)
DATA = json.loads(lab.SAMPLES.read_text(encoding="utf8"))
T = 1700000000


class LabTests(unittest.TestCase):
    def test_version_defaults_and_type_checks(self):
        with TemporaryDirectory() as d:
            root=Path(d).resolve()
            old=validate_config(root,BASE)
            self.assertFalse(old.get("capture_scenes",False))
            for n in [2,20]:
                validate_config(root,dict(BASE,capture_scenes=True,login_threshold=n))
            for wrong in (True,1,21,2.5,"3",None):
                with self.assertRaises(ValueError):
                    validate_config(root,dict(BASE,login_threshold=wrong))
            for wrong in (1,0,"yes",None):
                with self.assertRaises(ValueError):
                    validate_config(root,dict(BASE,capture_scenes=wrong))

    def test_configured_threshold_preserved_in_event_and_catalog(self):
        with closing(Store(":memory:")) as store:
            rows=[dict(record=i,uid=str(i),at=T+i,eid=4625,subject="u",source="v",logon="2")
                  for i in range(1,4)]
            state=dict(at=T+3,procs=[],conns=[])
            self.assertEqual(store.record(state,[],True,dict(BASE,login_threshold=3),rows),1)
            e=store.events()[0]
            self.assertEqual(e["evidence"]["触发阈值"],3)
            self.assertEqual(e["evidence"]["失败次数"],3)
            self.assertEqual(store.record(state,[],True,dict(BASE,login_threshold=5),rows),0)
            self.assertEqual(store.events()[0]["evidence"]["触发阈值"],3)
        rule=next(r for r in catalog([],True,8,"ok",3) if r["code"]=="WIN-01")
        self.assertEqual(rule["threshold"],3)
        self.assertIn("至少 3 条",rule["desc"])

    def test_fixture_counts_labels_and_determinism(self):
        fixture=lab.experiments()
        self.assertEqual(fixture,lab.evaluate(DATA))
        for section in fixture.values():
            self.assertEqual(len(section["rows"]),12)
            self.assertEqual(len({r["id"] for r in section["rows"]}),12)
            self.assertEqual(sum(r["expected"] for r in section["rows"]),6)
            self.assertEqual(section["thresholds"],list(range(2,21)))
            for r in section["rows"]:
                self.assertEqual(len(r["results"]),19)
                self.assertTrue(r["why"])
                self.assertNotIn("expected",r["inputs"])

    def test_measured_disagreements_and_zero_prediction(self):
        trial=lab.experiments()
        for code,n,counts in [("WIN-01",3,(6,4,0,2)),("WIN-01",5,(4,1,2,5)),
                              ("FIM-02",8,(3,1,3,5)),("FIM-02",5,(6,2,0,4))]:
            r=lab.measure(trial[code],n)
            self.assertEqual(tuple(r[k] for k in ("tp","fp","fn","tn")),counts)
        self.assertAlmostEqual(lab.measure(trial["WIN-01"],5)["f1"],8/11)
        r=lab.measure(trial["WIN-01"],20)
        self.assertIsNone(r["precision"])
        self.assertEqual(r["f1"],0)
        self.assertEqual(r["recall"],0)

    def test_labels_are_not_inputs_to_the_rule(self):
        alternate=json.loads(json.dumps(DATA))
        for rows in alternate.values():
            for row in rows:
                row[2]=not row[2]
        changed=lab.evaluate(alternate)
        for name,section in lab.experiments().items():
            self.assertEqual([r["results"] for r in changed[name]["rows"]],
                             [r["results"] for r in section["rows"]])

    def test_all_login_cases_match_ingestion_across_multiple_samples(self):
        labdata=lab.experiments()["WIN-01"]
        for sample,results in zip(DATA["WIN-01"],labdata["rows"]):
            times,mode=sample[3:5]
            for idx,n in enumerate(labdata["thresholds"]):
                with closing(Store(":memory:")) as store:
                    for i,t in enumerate(times,1):
                        row=dict(record=i,uid=str(i),eid=4625,at=T+t,
                            subject="" if mode=="unknown" else "A",logon="2",
                            source="" if mode=="nosource" else str(i%2) if mode=="split" else "S")
                        state=dict(at=T+t,procs=[],conns=[])
                        store.record(state,[],True,dict(BASE,login_threshold=n),[row])
                    actual=[(e["at"]-T,e["evidence"]["失败次数"]) for e in reversed(store.events())]
                    self.assertEqual(actual,results["results"][idx],(sample[0],n))

    def test_all_file_cases_match_normal_store(self):
        labdata=lab.experiments()["FIM-02"]
        for sample,results in zip(DATA["FIM-02"],labdata["rows"]):
            for idx,n in enumerate(labdata["thresholds"]):
                with closing(Store(":memory:")) as store:
                    opts=dict(BASE,burst_threshold=n,disabled_rules=["FIM-01"])
                    state=dict(at=T,procs=[],conns=[])
                    groups=[Scope("files",str(i+1)) for i in range(max(map(len,sample[3])))]
                    store.record(state,groups,True,opts)
                    for i,counts in enumerate(sample[3],1):
                        for group,count in zip(groups,counts):
                            group.items.update({f"{group.name}/{i}-{j}":"sha" for j in range(count)})
                        store.record(dict(state,at=T+i),groups,True,opts)
                    actual=[(e["at"]-T,int(e["object"]),e["evidence"]["变化文件数"]) for e in reversed(store.events())]
                    self.assertEqual(actual,results["results"][idx],(sample[0],n))

    def test_nonstandard_thresholds(self):
        data=lab.experiments(500)
        self.assertEqual(data["FIM-02"]["thresholds"][-1],500)
        self.assertEqual(lab.measure(data["FIM-02"],500)["fp"],0)
        self.assertEqual(data["WIN-01"]["thresholds"][-1],20)


if __name__ == "__main__":
    unittest.main()
