"""Test only isolated temporary data. No actual drives, caches or personal folders."""
import json, os, stat, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from core import Auditor, Rule, candidate_metadata, scan_rule, safe_unlink_test, windows_unlink
from deep_audit import audit_volume, AllocationReader, name_blocked
from app import compare_audits

class DeepFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='StorageSentryDeepTest-')
        self.root=Path(self.tmp.name)
        for p in ('visible/sub','visible/sub/deeper','hidden/.ordinary','My CV & GD','private','Users/Somebody','Windows/System32/config','Program Files/Example','excluded','visible/.git'):
            (self.root/p).mkdir(parents=True,exist_ok=True)
        (self.root/'visible/sub/deeper/a.bin').write_bytes(b'a'*101)
        (self.root/'visible/root.zip').write_bytes(b'b'*50)
        (self.root/'hidden/.ordinary/store.bin').write_bytes(b'x'*33)
        (self.root/'Program Files/Example/app.exe').write_bytes(b'c'*17)
        for d in ('My CV & GD','private','Users/Somebody','Windows/System32/config','excluded','visible/.git'):
            (self.root/d/'do-not-read.bin').write_bytes(b'x'*900)
        (self.root/'root.iso').write_bytes(b'i'*19)
        self.vol={'drive':str(self.root),'used':99999,'total':100000,'free':1}
    def tearDown(self):self.tmp.cleanup()
    def audit(self,**kw):return audit_volume(self.vol,threading.Event(),lambda _:None,(self.root/'excluded',),**kw)
    def test_hierarchy_exact_logical_and_privacy(self):
        r=self.audit()
        self.assertEqual(r['logical_bytes'],220)
        self.assertEqual(r['files'],5)
        self.assertEqual(r['hidden_bytes'],33)
        self.assertEqual(r['hidden_files'],1)
        self.assertGreaterEqual(r['excluded_entries'],6)
        self.assertEqual(r['status'],'complete within allowed scope')
        ser=json.dumps(r)
        for p in ('My CV & GD','Somebody','do-not-read.bin','root.iso','Windows/System32','private','excluded/'):
            self.assertNotIn(p,ser)
        self.assertIn('deeper',ser)
        self.assertEqual(r['tree']['direct_bytes'],19)
        self.assertEqual(sum(x['bytes'] for x in r['largest_types']),r['logical_bytes'])
        self.assertTrue((self.root/'root.iso').exists())
    def test_bounded_output_preserves_totals(self):
        for i in range(20):
            p=self.root/f'folder{i:02}';p.mkdir();(p/'file.bin').write_bytes(b'x'*10)
        r=self.audit()
        self.assertEqual(r['logical_bytes'],420)
        self.assertLessEqual(len(r['tree']['children']),8)
        self.assertGreater(r['tree']['children_count'],8)
        self.assertLessEqual(len(r['largest_folders']),50)
    def test_cancel_and_budget_partial(self):
        r=self.audit(_limits=(60,2));self.assertEqual(r['status'],'partial');self.assertLessEqual(r['entries'],2)
        c=threading.Event();c.set()
        r=audit_volume(self.vol,c,lambda _:None)
        self.assertEqual(r['status'],'partial');self.assertEqual(r['stop_reason'],'cancelled')
    def test_reparse_symlink_skipped(self):
        try:(self.root/'link').symlink_to(self.root/'My CV & GD',target_is_directory=True)
        except OSError:self.skipTest('Symlink not allowed on this system')
        r=self.audit();self.assertEqual(r['logical_bytes'],220);self.assertNotIn(str(self.root/'link'),[x['path'] for x in r['tree']['children']])
    def test_allocation_count_without_double_link(self):
        p=self.root/'visible/root.zip';q=self.root/'visible/alias.zip'
        try:os.link(p,q)
        except OSError:self.skipTest('Hard links unavailable')
        r=self.audit(allocation=True)
        self.assertEqual(r['logical_bytes'],270)
        self.assertEqual(r['duplicate_links'],1)
        self.assertIsInstance(r['allocated_bytes'],int)
        self.assertEqual(r['allocation_unknown'],0)
    def test_selected_folder_deep_never_eligible(self):
        e=Auditor(lambda:[],lambda:[self.vol],lambda:{},safe_unlink_test, self.root/'logs')
        # Windows fixtures normally live under the real profile's AppData, which
        # the production custom-path policy intentionally refuses. Test a synthetic profile.
        with patch.dict(os.environ,{'USERPROFILE':str(self.root/'SyntheticProfile')}):
            e.start_scan(False,(),(self.root/'visible',))
            deadline=time.monotonic()+10
            while e.status()['phase']=='scanning' and time.monotonic()<deadline:time.sleep(.02)
        s=e.status();self.assertEqual(s['phase'],'ready');self.assertEqual(s['custom_hierarchy'][0]['logical_bytes'],151)
        self.assertFalse(e.manifests)
        with self.assertRaises(ValueError):e.create_plan(s['scan_id'],['visible'])
        self.assertTrue((self.root/'visible/root.zip').exists())
        self.assertNotIn('root.zip',json.dumps(s))
    def test_deep_auditor_integration(self):
        e=Auditor(lambda:[],lambda:[self.vol],lambda:{},safe_unlink_test)
        e.start_scan(True,(self.root/'excluded',))
        deadline=time.monotonic()+10
        while e.status()['phase']=='scanning' and time.monotonic()<deadline:time.sleep(.02)
        s=e.status();self.assertEqual(s['phase'],'ready');self.assertEqual(s['hierarchy'][0]['logical_bytes'],220)
        self.assertFalse(e.manifests)
    def test_windows_identity_fallback_simulated(self):
        f=self.root/'visible/root.zip';real=f.lstat()
        cached=SimpleNamespace(st_mode=real.st_mode,st_file_attributes=0,st_size=real.st_size,
            st_mtime_ns=real.st_mtime_ns,st_ctime_ns=real.st_ctime_ns,st_ino=0,st_dev=0,st_nlink=0)
        rule=Rule('fixture','Fixture',f.parent,'auto','Fixture',0,('.zip',))
        cutoff=time.time_ns()
        calls=[]
        def lookup(p):calls.append(p);return real
        reason,actual=candidate_metadata(f,cached,rule,cutoff,windows=True,stat_fn=lookup)
        self.assertEqual(reason,'candidate');self.assertEqual(actual.st_ino,real.st_ino);self.assertEqual(calls,[f])
        reason,_=candidate_metadata(f.with_suffix('.docx'),cached,rule,cutoff,windows=True,stat_fn=lookup)
        self.assertEqual(reason,'extension');self.assertEqual(len(calls),1)
        reason,_=candidate_metadata(f,cached,rule,cutoff,windows=True,stat_fn=lambda _:cached)
        self.assertEqual(reason,'identity_unavailable')
        hard=SimpleNamespace(**vars(cached));hard.st_ino=1;hard.st_nlink=2
        reason,_=candidate_metadata(f,cached,rule,cutoff,windows=True,stat_fn=lambda _:hard)
        self.assertEqual(reason,'hard_link')
        changed=SimpleNamespace(**vars(cached));changed.st_size+=1;changed.st_ino=1;changed.st_nlink=1
        reason,_=candidate_metadata(f,cached,rule,cutoff,windows=True,stat_fn=lambda _:changed)
        self.assertEqual(reason,'changed_during_scan')
    def test_growth_comparison(self):
        prev={'time':'2026-01-01','drives':[{'drive':'C:','total':1000,'used':100}],'rows':[{'id':'a','label':'A','path':'cache','bytes':10,'status':'complete'},{'id':'b','path':'cache2','bytes':99,'status':'partial'}]}
        cur={'time':'2026-01-02','drives':[{'drive':'C:','total':1000,'used':140}],'rows':[{'id':'a','label':'A','path':'cache','bytes':15,'status':'complete'},{'id':'b','path':'cache2','bytes':1,'status':'complete'}]}
        g=compare_audits([prev,cur]);self.assertEqual(g['drives'][0]['used_delta'],40);self.assertEqual(g['caches'],[{'label':'A','delta':5}])
        self.assertIsNone(compare_audits([prev]))

@unittest.skipUnless(os.name=='nt','Actual Windows-native fixture required')
class WindowsNativeDeepTests(unittest.TestCase):
    def test_native_scandir_identity_to_exclusive_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeIdentity-') as d:
            p=Path(d);f=p/'test.zip';f.write_bytes(b'dummy only')
            r,m=scan_rule(Rule('fixture','Fixture',p,'auto','Fixture',0,('.zip',)),threading.Event(),time.monotonic()+10)
            self.assertEqual(r['eligible_files'],1)
            self.assertEqual(windows_unlink(m[0],p),'deleted')
            self.assertFalse(f.exists())
    def test_native_allocated_bytes(self):
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeAllocation-') as d:
            p=Path(d)/'test.bin';p.write_bytes(b'fixture only'*1000)
            result=AllocationReader().query(p,p.lstat())
            self.assertIsNotNone(result);self.assertGreaterEqual(result[0],0);self.assertFalse(result[1])
            self.assertTrue(p.exists())

if __name__=='__main__':unittest.main(verbosity=2)
