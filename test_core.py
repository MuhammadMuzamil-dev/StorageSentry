"""Fixture-only tests; never touches real Windows caches or personal data."""
import unittest, tempfile, os, time, threading, json, http.client, secrets
from pathlib import Path
from core import (Auditor,Rule,FileRecord,scan_rule,safe_unlink_test,windows_unlink,
                  path_chain_safe,protected,volume_overview,custom_allowed,windows_probe)
from app import LocalServer

class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='StorageSentryTest-')
        self.root=Path(self.tmp.name)
        self.a=self.root/'cacheA';self.b=self.root/'cacheB';self.manual=self.root/'manual'
        for d in (self.a,self.b,self.manual):d.mkdir()
        self.af=self.a/'a.zip';self.af.write_bytes(b'abc'*100)
        self.bf=self.b/'b.zip';self.bf.write_bytes(b'xyz'*200)
        self.mf=self.manual/'m.zip';self.mf.write_bytes(b'keep')
        self.private=self.root/'My CV & GD';self.private.mkdir()
        self.priv=self.private/'private.zip';self.priv.write_bytes(b'never touch')
        self.rules=[Rule('a','A',self.a,'auto','fixture',0,('.zip',)),
                    Rule('b','B',self.b,'auto','fixture',0,('.zip',)),
                    Rule('m','Manual',self.manual,'manual','fixture',0,('.zip',)),
                    Rule('protected','Protected',self.private,'auto','fixture',0,('.zip',))]
        def volumes():return [{'drive':'fixture','total':100000,'free':50000,'used':50000}]
        self.e=Auditor(lambda:self.rules,volumes,lambda:{},safe_unlink_test,self.root/'logs')
    def tearDown(self):
        self.e.cancel.set()
        self.wait(('ready','cancelled','cleaned','idle','error'))
        self.tmp.cleanup()
    def wait(self,phases=('ready',)):
        end=time.monotonic()+10
        while time.monotonic()<end:
            s=self.e.status()
            if s['phase'] in phases:return s
            time.sleep(.02)
        self.fail('Job did not finish')
    def scan(self):
        self.e.start_scan();return self.wait()
    def test_scan_read_only_and_protected(self):
        s=self.scan()
        self.assertTrue(all(p.exists() for p in (self.af,self.bf,self.mf,self.priv)))
        rows={r['id']:r for r in s['rows']}
        self.assertEqual(rows['a']['eligible_files'],1)
        self.assertEqual(rows['m']['eligible_files'],0)
        self.assertEqual(rows['protected']['status'],'protected')
        self.assertNotIn('a.zip',json.dumps(s))
    def test_plan_no_deletion_and_exact_selection(self):
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.assertTrue(self.af.exists());self.assertTrue(self.bf.exists())
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertFalse(self.af.exists());self.assertTrue(self.bf.exists());self.assertTrue(self.mf.exists());self.assertTrue(self.priv.exists())
        self.assertEqual(s['cleanup']['rows'][0]['deleted'],1)
        self.assertIn('logical_bytes',s['cleanup']['rows'][0])
        with self.assertRaises(ValueError):self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']])
    def test_changed_and_new_file_skipped(self):
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.af.write_bytes(b'changed')
        new=self.a/'new.zip';new.write_bytes(b'new')
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertTrue(self.af.exists());self.assertTrue(new.exists())
        self.assertEqual(s['cleanup']['rows'][0]['changed'],1)
    def test_tampering_and_expiry(self):
        s=self.scan()
        for ids in (['m'],['protected'],['../other'],['a','a'],[],['unknown'],['a','m']):
            with self.assertRaises(ValueError):self.e.create_plan(s['scan_id'],ids)
        with self.assertRaises(ValueError):self.e.create_plan('stale',['a'])
        p=self.e.create_plan(s['scan_id'],['a'])
        with self.assertRaises(ValueError):self.e.start_cleanup('bad','CLEAN SELECTED',[f['id'] for f in p['files']])
        with self.assertRaises(ValueError):self.e.start_cleanup(p['token'],'yes',[f['id'] for f in p['files']])
        self.e.plan['expires']=time.monotonic()-1
        with self.assertRaises(ValueError):self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']])
        self.assertTrue(self.af.exists())
    def test_file_extension_restriction_and_age(self):
        (self.a/'important.docx').write_bytes(b'keep')
        (self.a/'secret.key').write_bytes(b'keep')
        s=self.scan();r=next(x for x in s['rows'] if x['id']=='a')
        self.assertEqual(r['eligible_files'],1)
        older=Rule('age','Age',self.a,'auto','fixture',30,('.zip',))
        row,manifest=scan_rule(older,threading.Event(),time.monotonic()+5)
        self.assertEqual(len(manifest),0)
    def test_eligibility_diagnostics_match_policy(self):
        wrong=self.a/'document.docx';wrong.write_bytes(b'keep')
        row,mf=scan_rule(self.rules[0],threading.Event(),time.monotonic()+5)
        self.assertEqual(row['eligibility_reasons'],{'candidate':1,'extension':1})
        self.assertEqual(sum(row['eligibility_reasons'].values()),row['files'])
        self.assertEqual(row['eligible_files'],len(mf))
        fresh=Rule('fresh','Recent',self.a,'auto','fixture',7,('.zip',))
        row,mf=scan_rule(fresh,threading.Event(),time.monotonic()+5)
        self.assertEqual(row['eligibility_reasons'],{'age':2})
        self.assertEqual(row['eligible_files'],0)
        row,mf=scan_rule(self.rules[2],threading.Event(),time.monotonic()+5)
        self.assertEqual(row['eligibility_reasons'],{'manual':1})
        self.assertEqual(row['eligible_files'],0)
        self.assertTrue(all(p.exists() for p in (self.af,wrong,self.mf,self.priv)))
    def test_hardlink_excluded(self):
        link=self.a/'hard.zip'
        try:os.link(self.bf,link)
        except OSError:self.skipTest('Hard links unavailable')
        s=self.scan();rows={r['id']:r for r in s['rows']}
        self.assertEqual(rows['b']['eligible_files'],0)
        self.assertEqual(rows['a']['eligible_files'],1)
        self.assertTrue(link.exists())
    def test_symlink_never_followed(self):
        try:(self.a/'link').symlink_to(self.private,target_is_directory=True)
        except OSError:self.skipTest('Symlink privilege unavailable')
        s=self.scan();row=next(x for x in s['rows'] if x['id']=='a')
        self.assertEqual(row['eligible_files'],1)
        self.assertTrue(self.priv.exists())
    def test_replaced_directory_blocked(self):
        try:
            probe=self.root/'probe';probe.symlink_to(self.private,target_is_directory=True);probe.unlink()
        except OSError:self.skipTest('Symlink privilege unavailable')
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.a.rename(self.root/'oldA')
        self.a.symlink_to(self.private,target_is_directory=True)
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);result=self.wait(('cleaned',))
        self.assertTrue(self.priv.exists());self.assertEqual(result['cleanup']['rows'][0]['blocked'],1)
    def test_partial_no_cleanup(self):
        for i in range(5):(self.a/f'{i}.zip').write_bytes(b'x')
        row,mf=scan_rule(self.rules[0],threading.Event(),time.monotonic()+10,max_files=2)
        self.assertEqual(row['status'],'partial');self.assertEqual(mf,[])
    def test_custom_exclusion(self):
        self.e.start_scan(False,(self.a,));s=self.wait()
        row=next(x for x in s['rows'] if x['id']=='a')
        self.assertEqual(row['status'],'protected')
        self.assertTrue(self.af.exists())
    def test_cancelled_scan_no_manifest(self):
        cancel=threading.Event();cancel.set()
        row,mf=scan_rule(self.rules[0],cancel,time.monotonic()+5)
        self.assertEqual(row['status'],'partial');self.assertFalse(mf)
    def test_locked_or_denied_simulated(self):
        self.e.unlink=lambda r,root:'locked_or_denied'
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertEqual(s['cleanup']['rows'][0]['locked_or_denied'],1);self.assertTrue(self.af.exists())
    def test_local_log_no_individual_filenames(self):
        self.scan()
        logs=list((self.root/'logs').glob('*.jsonl'));self.assertEqual(len(logs),1)
        text=logs[0].read_text();self.assertNotIn('a.zip',text);self.assertNotIn('private.zip',text)
    def test_custom_folder_policy(self):
        profile=self.root/'Users'/'Person'
        volumes=[{'drive':str(self.root)}]
        self.assertFalse(custom_allowed(profile/'Desktop',volumes,profile))
        self.assertFalse(custom_allowed(profile/'Desktop'/'My CV & GD',volumes,profile))
        self.assertFalse(custom_allowed(self.root/'Users'/'Other'/'Data',volumes,profile))
        self.assertFalse(custom_allowed(profile/'AppData'/'Local'/'Browser',volumes,profile))
        self.assertTrue(custom_allowed(profile/'Desktop'/'SafeFolder',volumes,profile))
        self.assertTrue(custom_allowed(self.root/'Installers',volumes,profile))
    def test_cleanup_locked_by_qa_gate(self):
        self.e.cleanup_enabled=False
        s=self.scan()
        self.assertFalse(s['cleanup_enabled'])
        with self.assertRaises(ValueError):self.e.create_plan(s['scan_id'],['a'])
        self.assertTrue(self.af.exists())
    def test_exact_per_file_selection(self):
        other=self.a/'another.zip';other.write_bytes(b'keep')
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.assertEqual(len(p['files']),2)
        chosen=next(f for f in p['files'] if f['path']==str(self.af))
        self.assertIn('modified',chosen);self.assertIn('created_or_changed',chosen)
        for bad in ([],['bad'],[chosen['id'],chosen['id']]):
            with self.assertRaises(ValueError):self.e.start_cleanup(p['token'],'CLEAN SELECTED',bad)
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[chosen['id']]);self.wait(('cleaned',))
        self.assertFalse(self.af.exists());self.assertTrue(other.exists());self.assertTrue(self.bf.exists())

    def test_probe_blocks_held_candidates(self):
        self.e.probe=lambda rec,root:'locked_or_denied' if rec.path==self.af else 'verified'
        s=self.scan();r=next(r for r in s['rows'] if r['id']=='a')
        self.assertEqual(r['policy_matched_files'],1);self.assertEqual(r['eligible_files'],0)
        self.assertEqual(r['eligibility_reasons']['native_locked_or_denied'],1)
        self.assertTrue(self.af.exists())

    def test_fresh_log_not_selected(self):
        log=self.a/'today.log';log.write_bytes(b'active')
        self.rules[0]=Rule('a','Temp',self.a,'auto','fixture',0,('.zip',))
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.assertEqual([f['path'] for f in p['files']],[str(self.af)])
        self.assertTrue(log.exists())

    def test_zero_removed_reports_reason_and_no_path_in_log(self):
        self.e.unlink=lambda rec,root:'locked_or_denied'
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertEqual(s['cleanup']['removed'],0)
        self.assertIn('No files were removed',s['message'])
        self.assertEqual(s['cleanup']['file_results'][0]['outcome'],'locked_or_denied')
        self.assertTrue(self.af.exists())
        log=''.join(p.read_text() for p in (self.root/'logs').glob('*.jsonl'))
        self.assertIn('cleanup_request',log);self.assertNotIn('a.zip',log)

    def test_volume_telemetry_failure_does_not_stall_cleanup(self):
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        def unavailable():raise OSError('fixture only')
        self.e.volumes_fn=unavailable
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertEqual(s['cleanup']['removed'],1);self.assertFalse(self.af.exists())

    def test_sensitive_root_and_trailing_alias(self):
        from core import blocked_name
        self.assertTrue(blocked_name('private'))
        self.assertTrue(blocked_name('confidential. '))
        self.assertTrue(blocked_name('id.pem',True))
        self.assertFalse(custom_allowed(self.root/'private',[{'drive':str(self.root)}],self.root/'User'))

    def test_cleanup_exception_does_not_skip_remaining_selected(self):
        more=self.a/'more.zip';more.write_bytes(b'fixture')
        def operation(rec,root):
            if rec.path==self.af:raise OSError('dummy failure')
            return safe_unlink_test(rec,root)
        self.e.unlink=operation
        s=self.scan();p=self.e.create_plan(s['scan_id'],['a'])
        self.e.start_cleanup(p['token'],'CLEAN SELECTED',[f['id'] for f in p['files']]);s=self.wait(('cleaned',))
        self.assertEqual(s['cleanup']['removed'],1)
        self.assertTrue(self.af.exists());self.assertFalse(more.exists())
        self.assertEqual(s['cleanup']['rows'][0]['error'],1)

    def test_http_local_auth_and_cleanup_flow(self):
        token=secrets.token_urlsafe(20)
        server=LocalServer(self.e,token)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        port=server.server_port
        def req(path,body={},auth=True,origin=None,host=None):
            conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
            headers={'Content-Type':'application/json','Origin':origin or server.origin}
            if auth:headers['X-Local-Token']=token
            if host:headers['Host']=host
            conn.request('POST',path,json.dumps(body),headers)
            r=conn.getresponse();code=r.status;d=json.loads(r.read());conn.close();return code,d
        try:
            self.assertEqual(req('/api/state',auth=False)[0],403)
            self.assertEqual(req('/api/state',origin='http://evil.invalid')[0],403)
            self.assertEqual(req('/api/state',host='evil.invalid')[0],403)
            self.assertEqual(req('/api/cleanup',{'token':'x','phrase':'CLEAN SELECTED'})[0],400)
            self.assertEqual(req('/api/scan',{'deep':True,'deep_budget':'bad'})[0],400)
            self.assertEqual(req('/api/scan',{'deep':True,'allocation':'true'})[0],400)
            self.assertEqual(req('/api/scan',{'deep':False})[0],202)
            s=self.wait()
            self.assertEqual(req('/api/plan',{'scan_id':s['scan_id'],'ids':['m']})[0],400)
            code,p=req('/api/plan',{'scan_id':s['scan_id'],'ids':['b']});self.assertEqual(code,200)
            self.assertTrue(self.bf.exists())
            self.assertEqual(req('/api/cleanup',{'token':p['token'],'phrase':'CLEAN SELECTED','path':str(self.a)})[0],400)
            self.assertEqual(req('/api/cleanup',{'token':p['token'],'phrase':'CLEAN SELECTED','file_ids':[f['id'] for f in p['files']]})[0],202)
            self.wait(('cleaned',));self.assertFalse(self.bf.exists());self.assertTrue(self.af.exists())
        finally:server.shutdown();server.server_close()

@unittest.skipUnless(os.name=='nt','Requires actual Windows kernel; run RUN_TESTS.cmd on Windows')
class WindowsNativeTests(unittest.TestCase):
    def test_native_exclusive_handle_fixture(self):
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeTest-') as d:
            root=Path(d);f=root/'fixture.zip';f.write_bytes(b'fixture only')
            rec=FileRecord.from_stat(f,f.lstat())
            self.assertEqual(windows_probe(rec,root),'verified');self.assertTrue(f.exists())
            result=windows_unlink(rec,root)
            self.assertEqual(result,'deleted')
            self.assertFalse(f.exists())
    def test_native_probe_locked_fixture(self):
        import ctypes as c
        from ctypes import wintypes as w
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeTest-') as d:
            root=Path(d);f=root/'fixture.zip';f.write_bytes(b'dummy')
            rec=FileRecord.from_stat(f,f.lstat())
            k=c.WinDLL('kernel32',use_last_error=True)
            k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
            k.CreateFileW.restype=w.HANDLE
            k.CloseHandle.argtypes=[w.HANDLE]
            handle=k.CreateFileW(str(f),0x80000000,1,None,3,0,None)
            self.assertNotIn(handle,(None,c.c_void_p(-1).value))
            try:
                self.assertEqual(windows_probe(rec,root),'locked_or_denied')
                self.assertTrue(f.exists())
            finally:k.CloseHandle(handle)
            self.assertEqual(windows_probe(rec,root),'verified')
            self.assertTrue(f.exists())
    def test_native_auditor_selected_cleanup_fixture(self):
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeJob-') as d:
            root=Path(d);cache=root/'cache';cache.mkdir()
            selected=cache/'selected.zip';unselected=cache/'unselected.zip';changed=cache/'changed.zip'
            for f in (selected,unselected,changed):f.write_bytes(b'fixture only')
            volumes=lambda:[{'drive':str(root),'total':1000,'used':100,'free':900}]
            engine=Auditor(lambda:[Rule('fixture','Fixture',cache,'auto','fixture',0,('.zip',))],volumes,lambda:{})
            def wait(phase):
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    s=engine.status()
                    if s['phase']==phase:return s
                    if s['phase']=='error':self.fail('Native fixture worker failed')
                    time.sleep(.02)
                self.fail('Native fixture worker timed out')
            engine.start_scan();s=wait('ready')
            p=engine.create_plan(s['scan_id'],['fixture'])
            self.assertEqual(len(p['files']),3)
            changed.write_bytes(b'changed after preview')
            ids=[f['id'] for f in p['files'] if Path(f['path']).name in ('selected.zip','changed.zip')]
            engine.start_cleanup(p['token'],'CLEAN SELECTED',ids);s=wait('cleaned')
            self.assertEqual(s['cleanup']['removed'],1)
            self.assertFalse(selected.exists());self.assertTrue(unselected.exists());self.assertTrue(changed.exists())
            self.assertEqual({r['outcome'] for r in s['cleanup']['file_results']},{'deleted','changed'})
    def test_native_changed_file_fixture(self):
        with tempfile.TemporaryDirectory(prefix='StorageSentryNativeTest-') as d:
            root=Path(d);f=root/'fixture.zip';f.write_bytes(b'fixture')
            rec=FileRecord.from_stat(f,f.lstat());f.write_bytes(b'changed data')
            self.assertEqual(windows_unlink(rec,root),'changed');self.assertTrue(f.exists())
    def test_native_volume_overview(self):
        self.assertTrue(volume_overview())

if __name__=='__main__':unittest.main(verbosity=2)
