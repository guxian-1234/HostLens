"""File correlation, per-scan provenance, compatibility and isolation."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hostlens import batches, filelab, pins
from hostlens.collect import Scope, file_scope
from hostlens.rules import diff
from hostlens.store import Store

T = 1712345678
CFG = dict(burst_threshold=8, disabled_rules=[])


def sha(text):
    return sha256(text.encode()).hexdigest()


def compare(left, right, **options):
    return diff('files', 'folder', {k: sha(v) for k, v in left.items()},
                {k: sha(v) for k, v in right.items()}, options.pop("complete", True),
                options.pop("threshold", 8), **options)


def codes(events):
    return sorted(e["rule"] for e in events)


class CorrelationTests(unittest.TestCase):
    def test_unique_nonempty_move_only_counts_once(self):
        result = compare({'old/a': 'a'}, {'new/b': 'a'}, threshold=2)
        self.assertEqual(codes(result), ['FIM-04'])
        v = result[0]['evidence']
        self.assertEqual((v['原位置'], v['位置']), ('old/a', 'new/b'))
        self.assertEqual(v['本次摘要'], v['上次摘要'])
        self.assertEqual(v['本次摘要'], sha("a"))
        result = compare({'a': '1','b':'2'}, {'c':'2','d':'1'}, threshold=2)
        self.assertEqual(codes(result), ['FIM-02','FIM-04','FIM-04'])
        self.assertEqual(result[-1]['evidence']['变化文件数'], 2)

    def test_ambiguous_and_empty_digests_stay_separate(self):
        for before, after in [
            ({"a":"a","b":"a"},{"c":"a","b":"a"}),
            ({"a":"a","b":"a"},{"c":"a"}),
            ({"a":"a"},{"b":"a","c":"a"}),
            ({"a":""},{"b":""}),
            ({"a":"x","b":"y"},{"b":"x"}),
            ({"a":"x"},{"b":"different"}),
        ]:
            with self.subTest(before=before, after=after):
                result = compare(before, after)
                self.assertNotIn("FIM-04", codes(result))
                self.assertGreaterEqual(len(result),2)

    def test_disabled_move_reverts_to_normal_per_path_events(self):
        events = compare({"a":"x"},{"b":"x"}, disabled=["FIM-04"],threshold=2)
        self.assertEqual(codes(events), ["FIM-01","FIM-01","FIM-02"])

    def test_partial_scans_and_unknown_previous_disable_matching(self):
        left,right={"a":"x"},{"b":"x"}
        self.assertEqual(codes(compare(left,right,complete=False)),["FIM-01"])
        self.assertEqual(codes(compare(left,right,previous_complete=False)),["FIM-01","FIM-01"])

    def test_template_requires_three_distinct_previous_digests_in_place(self):
        result = compare(dict(a='a',b='b',c='c',d='d'),dict.fromkeys('abcd','new'),threshold=3)
        self.assertEqual(codes(result), ["FIM-01"]*4 + ["FIM-02","FIM-05"])
        v = result[-1]['evidence']
        self.assertEqual((v['变化文件数'], v['原摘要种数'], v['共同摘要']), (4,4,sha('new')))
        for left, right in [
            (dict(a='a',b='b',c='c'),dict.fromkeys("abc","")),
            (dict(a='a',b='a',c='c'),dict.fromkeys("abc","new")),
            (dict(a='a',b='b',c='new'),dict.fromkeys("abc","new")),
            (dict(a='a',b='b'),dict.fromkeys("abc","new")),
            ({},dict.fromkeys("abc","new")),
        ]:
            self.assertNotIn("FIM-05", codes(compare(left, right)))

    def test_separate_template_clusters_and_metadata_restrictions(self):
        before = dict(zip('abcdef','abcdef'))
        after = dict(zip('abcdef','111222'))
        result = compare(before,after)
        self.assertEqual([e["evidence"]["共同摘要"] for e in result if e["rule"]=="FIM-05"],
                         [sha("1"), sha("2")])
        for extra in [dict(previous_complete=False),dict(complete=False),dict(disabled=["FIM-05"])]:
            self.assertNotIn("FIM-05",codes(compare(before,after,**extra)))
        for kind in ("hosts","startup"):
            self.assertFalse(any(e["rule"].startswith("FIM-") for e in diff(kind,"",before,after,True,2)))


class ScanTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.path = self.base / "data.sqlite3"
        self.store = Store(self.path)
        self.addCleanup(lambda: self.store.close())

    def save(self, *groups, at=T, disabled=()):
        return self.store.record(dict(at=at, procs=[], conns=[]), groups, False,
                                 dict(CFG, disabled_rules=list(disabled)))

    def batches(self):
        return batches.recent(self.store.db)

    def reopen(self):
        self.store.close()
        self.store = Store(self.path)

    def test_same_second_different_scopes_shared_event_and_reopen(self):
        self.save(Scope("files","a"),Scope("files","aa"))
        g1, g2 = Scope("files","a",{"a/x":"a"}),Scope("files","aa",{"aa/x":"a"})
        self.save(g1,g2)
        self.save(Scope("files","a"))
        self.save(g1)
        self.reopen()
        latest, middle, near, first = self.batches()
        self.assertEqual([b['id'] for b in self.batches()], [4,3,2,1])
        self.assertEqual(first['ids'],latest['ids'])
        self.assertEqual(near['scope'],"aa")
        self.assertNotEqual(near['ids'],first['ids'])
        self.assertNotEqual(middle['ids'],first['ids'])
        self.assertEqual(len(self.store.events()),3)
        self.assertEqual(next(e["hits"] for e in self.store.events() if e["id"] in latest["ids"]),2)

    def test_pinned_original_path_stays_missing_after_move(self):
        root = self.base / "files"
        root.mkdir()
        old = root / '文件 A.txt'
        old.write_bytes(b'only test data')
        group = file_scope(root)
        self.save(group)
        pins.update_reference(self.store.db,[group],
            dict(operation='pin',path=str(old),sha=group.items[str(old)],rev=0))
        old.rename(root/'文件 B.txt')
        current = file_scope(root)
        self.save(current)
        self.assertEqual(codes(self.store.events()),["FIM-03","FIM-04"])
        pin = pins.list_pins(self.store.db,[current])[0]
        self.assertEqual((pin['state'],pin['path']),('missing',str(old)))
        self.assertEqual(len(self.batches()[0]['ids']),2)

    def test_restart_after_partial_blocks_one_round_of_cross_path_inference(self):
        self.save(Scope('files','root',{'a':'A'}))
        self.save(Scope('files','root',issues=['not readable']))
        self.reopen()
        self.save(Scope('files','root',{'b':'A'}))
        self.assertEqual(codes(self.store.events()), ['FIM-01','FIM-01'])
        self.assertFalse(self.batches()[0]['previousComplete'])
        self.save(Scope('files','root',{'c':'A'}))
        self.assertTrue(self.batches()[0]['previousComplete'])
        self.assertEqual(self.store.events()[0]['rule'],'FIM-04')

    def test_prior_version_unmarked_baseline_never_synthesizes_history(self):
        with self.store.db:
            self.store.db.execute("INSERT INTO baseline VALUES (?,?,?)", ('files','old',json.dumps({"a":"1"})))
        self.reopen()
        self.assertFalse(self.batches())
        self.save(Scope('files','old',{'b':'1'}))
        self.assertEqual(codes(self.store.events()),['FIM-01','FIM-01'])
        self.assertFalse(self.batches()[0]["previousComplete"])

    def test_different_roots_never_pair(self):
        self.save(Scope("files","a",{"a/a":"1"}),Scope("files","b"))
        self.save(Scope("files","a"),Scope("files","b",{"b/b":"1"}))
        self.assertEqual(codes(self.store.events()),['FIM-01']*2)
        self.assertEqual(len(self.batches()),2)

    def test_disabled_rules_cannot_leave_phantom_links(self):
        self.save(Scope("files","a"))
        self.save(Scope("files","a",{"a/x":"1"}),disabled=["FIM-01"])
        self.assertFalse(self.batches())
        self.save(Scope("files","a",{"a/x":"1"}))
        self.assertFalse(self.batches())
        self.save(Scope("files","a",{"a/x":"2"}))
        self.assertEqual(self.batches()[0]["expected"],1)

    def test_unchanged_scans_do_not_invalidate_history(self):
        self.save(Scope("files","a"))
        count = self.store.db.total_changes
        self.save(Scope("files","a"))
        self.assertEqual(count,self.store.db.total_changes)

    def test_failure_restores_baseline_alert_and_links(self):
        self.save(Scope("files","a",{'a':'1'}))
        with patch.object(batches, "prune", side_effect=RuntimeError("interrupt")):
            with self.assertRaises(RuntimeError):
                self.save(Scope("files","a",{'b':'1'}))
        self.assertFalse(self.batches())
        self.assertFalse(self.store.events())
        self.save(Scope("files","a",{'b':'1'}))
        self.assertEqual(codes(self.store.events()),["FIM-04"])
        self.assertEqual(len(self.batches()),1)

    def test_age_and_capacity_prune_links_only(self):
        self.save(Scope("files","root"))
        for i in range(102):
            self.save(Scope("files","root",{"x":str(i)}),at=T+i)
        self.assertEqual(len(self.batches()),100)
        self.assertEqual(self.batches()[-1]['id'],3)
        self.save(at=T+101+batches.MAX_AGE)
        self.assertEqual(len(self.batches()),1)
        self.save(at=T+102+batches.MAX_AGE)
        self.assertFalse(self.batches())
        self.assertEqual(len(self.store.events()),102)

    def test_limit_removes_whole_batches_and_cascade_marks_missing_links(self):
        self.save(Scope("files","root"))
        with patch.object(batches, 'MAX_LINKS', 3):
            self.save(Scope("files","root",{"x":"1","y":"2"}))
            self.save(Scope("files","root",{"x":"3","y":"4"}))
        self.assertEqual(len(self.batches()),1)
        self.assertEqual(self.batches()[0]['ids'],[4,3])
        with self.store.db:
            self.store.db.execute('DELETE FROM events WHERE id=3')
        remaining = self.batches()[0]
        self.assertEqual((remaining["expected"],remaining["ids"]), (2,[4]))
        self.assertFalse(self.store.db.execute("PRAGMA foreign_key_check").fetchall())


class FileLabTests(unittest.TestCase):
    def test_deterministic_standalone_evidence_and_cleanup(self):
        with TemporaryDirectory() as tmp:
            untouched = Path(tmp) / "unrelated.txt"
            untouched.write_bytes(b"private content")
            result = filelab.exercise(tmp)
            self.assertEqual(result,filelab.exercise(tmp))
            self.assertEqual((result["passed"],result["hits"]), (6,10))
            self.assertEqual(len(result["steps"][4]["events"]),5)
            self.assertEqual([untouched],list(Path(tmp).iterdir()))
            self.assertEqual(untouched.read_bytes(),b"private content")
            data = json.dumps(result)
            for text in (tmp, "private content","rev=A","rev=B","hostlens-files-"):
                self.assertNotIn(text,data)

    def test_cleanup_on_interrupted_sampling(self):
        with TemporaryDirectory() as tmp, patch.object(filelab,'file_scope',side_effect=OSError):
            with self.assertRaises(OSError):
                filelab.exercise(tmp)
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_validation_fails_when_expected_rule_is_suppressed(self):
        with patch.dict(filelab.CONFIG,disabled_rules=["FIM-05"]):
            data=filelab.exercise()
            self.assertEqual(data["passed"],5)
            self.assertFalse(data["steps"][4]["passed"])


if __name__ == '__main__':
    unittest.main()
