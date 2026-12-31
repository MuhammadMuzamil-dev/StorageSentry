"""Optional real Windows Chrome test. Dedicated temporary source/cache/browser profile only."""
import os, sys, tempfile, threading, subprocess, time, secrets, json
from pathlib import Path
from http.server import BaseHTTPRequestHandler
from core import Auditor, Rule
from app import Handler, LocalServer, ROOT

SCRIPT = r"""
(async()=>{
 const pause=ms=>new Promise(r=>setTimeout(r,ms));
 async function until(fn,label){for(let i=0;i<160;i++){if(fn())return;await pause(125)}throw Error('Timeout: '+label)}
 const $=id=>document.getElementById(id);
 // Actual real UI events, not mocked API responses.
 try{
  $('scan').click();await until(()=>$('status-pill').textContent==='ready','scan');
  const box=document.querySelector('#rows input[type=checkbox]:not(:disabled)');
  if(!box)throw Error('No eligible fixture');box.click();
  $('preview').click();await until(()=>$('confirm').open,'preview');
  const files=[...document.querySelectorAll('.candidate-file')];
  if(files.length!==3||files.some(f=>f.querySelector('input').checked))throw Error('Unexpected preview selection');
  $('phrase').value='CLEAN SELECTED';$('phrase').dispatchEvent(new Event('input'));
  if(!$('execute').disabled)throw Error('Enabled without file selection');
  files.find(f=>f.textContent.includes('selected.zip')).querySelector('input').click();
  files.find(f=>f.textContent.includes('changed.zip')).querySelector('input').click();
  await api('fixture-change'); // Changes ONLY the created test file after preview.
  if($('execute').disabled)throw Error('Execute disabled after exact selection');
  $('execute').click();await until(()=>$('status-pill').textContent==='cleaned','cleanup');
  if(!$('results').textContent.includes('1 confirmed removed')||!$('results').textContent.includes('Changed since preview'))throw Error('Unexpected receipt');
  document.querySelector('nav button[data-target="history-section"]').click();
  if(location.hash.slice(1)!==token)throw Error('Navigation lost session token');
  $('rescan').click();await until(()=>$('status-pill').textContent==='ready','rescan');
  document.querySelector('#rows input[type=checkbox]:not(:disabled)').click();
  $('preview').click();await until(()=>$('confirm').open,'second preview');
  await api('fixture-expire');$('select-preview-all').click();
  $('phrase').value='CLEAN SELECTED';$('phrase').dispatchEvent(new Event('input'));
  $('execute').click();await until(()=>$('plan-error').textContent.includes('expired'),'stale plan error');
  if(!$('confirm').open)throw Error('Error dialog lost');
  $('abort').click();await api('fixture-result',{ok:true});
 }catch(e){await api('fixture-result',{ok:false,error:String(e).slice(0,200)})}
})();
"""
def main():
    if os.name!='nt':raise RuntimeError('Windows Chrome test only')
    chrome=next((Path(os.environ[k])/'Google'/'Chrome'/'Application'/'chrome.exe' for k in ('ProgramFiles','ProgramFiles(x86)','LOCALAPPDATA') if k in os.environ and (Path(os.environ[k])/'Google'/'Chrome'/'Application'/'chrome.exe').is_file()),None)
    if not chrome:raise RuntimeError('Chrome not installed')
    with tempfile.TemporaryDirectory(prefix='StorageSentryBrowserQA-',ignore_cleanup_errors=True) as d:
        root=Path(d);cache=root/'cache';cache.mkdir()
        selected=cache/'selected.zip';keep=cache/'keep.zip';changed=cache/'changed.zip'
        for p in (selected,keep,changed):p.write_bytes(b'fixture only')
        restricted=root/'My CV & GD';restricted.mkdir();safe=restricted/'dummy.zip';safe.write_bytes(b'fixture only')
        rules=lambda:[Rule('fixture','Test cache',cache,'auto','fixture',0,('.zip',))]
        volumes=lambda:[{'drive':str(root),'total':10000000,'used':6000000,'free':4000000}]
        e=Auditor(rules,volumes,lambda:{},log_dir=root/'logs')
        token=secrets.token_urlsafe(32);done=threading.Event();result={}
        # Additional endpoints exist ONLY inside this test harness, never production.
        class FixtureHandler(Handler):
            def do_GET(self):
                if not self._host_ok():return super().do_GET()
                if self.path=='/':
                    html=(ROOT/'index.html').read_text(encoding='utf-8').replace('</body>','<script src="/fixture-test.js"></script></body>')
                    return self._send(200,html.encode(),'text/html; charset=utf-8')
                if self.path=='/fixture-test.js':return self._send(200,SCRIPT.encode(),'application/javascript')
                return super().do_GET()
            def do_POST(self):
                if self.path not in ('/api/fixture-change','/api/fixture-expire','/api/fixture-result'):return super().do_POST()
                if not self._auth():return self._send(403,{'error':'fixture auth'})
                n=int(self.headers.get('Content-Length','0'))
                if n>1024:return self._send(400,{'error':'fixture body limit'})
                body=json.loads(self.rfile.read(n))
                if self.path=='/api/fixture-change':changed.write_bytes(b'changed after preview')
                elif self.path=='/api/fixture-expire':
                    with e.lock:e.plan['expires']=time.monotonic()-1
                else:result.update(body);done.set()
                return self._send(200,{'ok':True})
        with LocalServer(e,token) as server:
            server.RequestHandlerClass=FixtureHandler
            threading.Thread(target=server.serve_forever,daemon=True).start()
            # A fresh headless profile; never attach to or read existing Chrome sessions.
            proc=subprocess.Popen([str(chrome),'--headless=new','--disable-gpu','--disable-background-networking','--disable-sync',
                '--disable-component-update','--disable-extensions','--no-first-run','--no-default-browser-check','--no-proxy-server',
                '--disable-dev-shm-usage','--user-data-dir='+str(root/'profile'),server.origin+'/#'+token],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                if not done.wait(60):raise RuntimeError('Isolated Chromium QA timed out')
                assert result.get('ok'),result
                assert not selected.exists() and keep.exists() and changed.exists() and safe.exists()
                assert e.status()['phase']=='ready'
                print('PASS: real Windows Chrome to native cleanup, exact selection, physical deletion, changed/unselected/protected retained, stale preview error',flush=True)
            finally:
                # Terminate ONLY the process started by this test.
                if proc.poll() is None:proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
                server.shutdown()
if __name__=='__main__':main()
