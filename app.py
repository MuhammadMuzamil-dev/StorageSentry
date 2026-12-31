"""Local-only browser UI. Start via START.cmd. No external packages or network calls."""
from __future__ import annotations
import os, sys, json, secrets, threading, webbrowser, hmac, time, hashlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from core import Auditor, path_chain_safe, protected

ROOT=Path(__file__).resolve().parent
MAX_BODY=32_768
QA_FILES=('core.py','deep_audit.py','app.py','index.html','ui.js','style.css','test_core.py','test_deep.py','test_ui.js','validate_windows.py','bootstrap.py','test_preflight.py','test_browser.py','test_headless_windows.py','release_payload.zip')

def fingerprint():
    h=hashlib.sha256()
    for name in QA_FILES:
        h.update(name.encode());h.update((ROOT/name).read_bytes())
    return h.hexdigest()

def qa_passed():
    try:
        p=ROOT/'windows_qa_pass.json'
        return path_chain_safe(p) and p.is_file() and p.stat().st_nlink==1 and p.stat().st_size<10000 and json.loads(p.read_text(encoding='utf-8')).get('fingerprint')==fingerprint()
    except (OSError,ValueError,AttributeError): return False

def compare_audits(audits):
    audits=sorted(audits,key=lambda x:x.get('time',''),reverse=True)
    if len(audits)<2:return None
    a,b=audits[:2]
    old={r.get('id'):r for r in b.get('rows',[]) or [] if r.get('status') in ('complete','not present')}
    caches=[]
    for r in a.get('rows',[]) or []:
        prev=old.get(r.get('id'))
        if not prev or r.get('status') not in ('complete','not present') or prev.get('path')!=r.get('path'):continue
        delta=r.get('bytes',0)-prev.get('bytes',0)
        if delta:caches.append({'label':r.get('label'),'delta':delta})
    drives=[]
    prior={d['drive']:d for d in b.get('drives',[]) or []}
    for d in a.get('drives',[]) or []:
        old_drive=prior.get(d['drive'])
        if old_drive and d.get('total')==old_drive.get('total'):
            drives.append({'drive':d['drive'],'used_delta':d['used']-old_drive['used']})
    return {'from':b['time'],'to':a['time'],'drives':drives,
            'caches':sorted(caches,key=lambda x:-abs(x['delta']))[:15]}

class LocalServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self, engine, token, port=0):
        super().__init__(('127.0.0.1',port),Handler)
        self.engine=engine; self.token=token
        self.origin=f'http://127.0.0.1:{self.server_port}'
        self.closed=threading.Event()

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass # Avoid request paths and tokens in logs.
    def _host_ok(self):
        return self.headers.get('Host')==f'127.0.0.1:{self.server.server_port}'
    def _send(self,status,data,ctype='application/json'):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type',ctype)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        try: self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError): pass
    def do_GET(self):
        if not self._host_ok(): return self._send(403,{'error':'Invalid host'})
        assets={'/':('index.html','text/html; charset=utf-8'),
                '/style.css':('style.css','text/css; charset=utf-8'),
                '/ui.js':('ui.js','application/javascript; charset=utf-8')}
        if self.path not in assets: return self._send(404,{'error':'Not found'})
        name,ctype=assets[self.path]
        return self._send(200,(ROOT/name).read_bytes(),ctype)
    def _auth(self):
        token=self.headers.get('X-Local-Token','')
        if not token.isascii() or len(token)>128:return False
        return (self._host_ok() and self.headers.get('Origin')==self.server.origin
              and hmac.compare_digest(token,self.server.token))
    def do_POST(self):
        if not self._auth(): return self._send(403,{'error':'Local session authentication required. Relaunch START.cmd.'})
        if self.headers.get('Content-Type','').split(';')[0]!='application/json':
            return self._send(415,{'error':'JSON only'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if n<0 or n>MAX_BODY: return self._send(413,{'error':'Payload too large'})
            body=json.loads(self.rfile.read(n) or b'{}')
            if not isinstance(body,dict): raise ValueError('Invalid body')
        except (ValueError,TypeError): return self._send(400,{'error':'Invalid JSON'})
        e=self.server.engine
        try:
            if self.path=='/api/state': return self._send(200,e.status())
            if self.path=='/api/scan':
                if set(body)-{'deep','exclusions','custom_paths','deep_budget','include_removable','allocation'} or not isinstance(body.get('deep',False),bool): raise ValueError('Invalid scan options')
                if body.get('deep_budget','standard') not in ('standard','extended') or any(not isinstance(body.get(k,False),bool) for k in ('include_removable','allocation')): raise ValueError('Invalid deep audit options')
                exclusions=body.get('exclusions',[])
                if not isinstance(exclusions,list) or len(exclusions)>50 or any(not isinstance(x,str) or len(x)>1024 for x in exclusions): raise ValueError('Invalid exclusions')
                cleaned=[]
                for x in exclusions:
                    p=Path(x.strip())
                    if not p.is_absolute() or '\x00' in x or not x.strip(): raise ValueError('Exclusions must be absolute folder paths.')
                    cleaned.append(p)
                targets=body.get('custom_paths',[])
                if not isinstance(targets,list) or len(targets)>5 or any(not isinstance(x,str) or len(x)>1024 for x in targets): raise ValueError('Invalid selected paths')
                selected=[]
                for x in targets:
                    p=Path(x.strip())
                    if not p.is_absolute() or '\x00' in x or not x.strip(): raise ValueError('Selected paths must be absolute folders.')
                    selected.append(p)
                e.start_scan(body.get('deep',False),tuple(cleaned),tuple(selected),body.get('deep_budget','standard'),body.get('include_removable',False),body.get('allocation',False));return self._send(202,{'ok':True})
            if self.path=='/api/cancel':
                e.cancel.set();return self._send(200,{'ok':True})
            if self.path=='/api/plan':
                if set(body)!={'scan_id','ids'}: raise ValueError('Unexpected plan fields')
                return self._send(200,e.create_plan(body['scan_id'],body['ids']))
            if self.path=='/api/cleanup':
                if set(body)!={'token','phrase','file_ids'}: raise ValueError('Unexpected cleanup fields')
                e.start_cleanup(body['token'],body['phrase'],body['file_ids']);return self._send(202,{'ok':True})
            if self.path=='/api/open':
                if set(body)!={'id'} or not isinstance(body['id'],str): raise ValueError('Invalid row')
                # No arbitrary paths from HTTP clients; open only a currently audited folder.
                row=next((x for x in e.status().get('rows',[])+e.status().get('discovery',[]) if x['id']==body['id']),None)
                if not row or row['status'] in ('not present','protected','protected or inaccessible'): raise ValueError('Folder unavailable')
                p=Path(row['path'])
                if protected(p) or not path_chain_safe(p) or not p.is_dir(): raise ValueError('Folder blocked')
                if os.name!='nt': raise ValueError('Windows only')
                os.startfile(str(p));return self._send(200,{'ok':True})
            if self.path=='/api/settings':
                if os.name!='nt': raise ValueError('Windows only')
                os.startfile('ms-settings:storagesense');return self._send(200,{'ok':True})
            if self.path=='/api/history':
                history=[]; audits=[]
                if e.log_dir and path_chain_safe(e.log_dir):
                    # Local-only, bounded read of this application's own logs.
                    for p in sorted(e.log_dir.glob('????-??-??.jsonl'),reverse=True)[:14]:
                        if not path_chain_safe(p) or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>5_100_000: continue
                        try:
                            for line in p.read_text(encoding='utf-8').splitlines()[-100:]:
                                v=json.loads(line)
                                history.append({'time':v.get('time'),'event':v.get('event'),
                                                'drives':v.get('drives') or [],
                                                'cache_bytes':sum(r.get('bytes',0) for r in (v.get('rows') or []))})
                                if v.get('event')=='audit' and v.get('time') and v.get('phase','ready')=='ready':
                                    audits.append(v)
                                    audits.sort(key=lambda x:x.get('time',''),reverse=True)
                                    del audits[2:]
                        except (OSError,ValueError,TypeError): continue
                history.sort(key=lambda x:x.get('time') or '',reverse=True)
                return self._send(200,{'history':history[:100],'growth':compare_audits(audits)})
            if self.path=='/api/exit':
                if e.status()['phase'] in ('scanning','cleaning'): raise ValueError('Cancel or finish the active job first.')
                self._send(200,{'ok':True});threading.Thread(target=self.server.shutdown,daemon=True).start();return
            return self._send(404,{'error':'Not found'})
        except ValueError as ex: return self._send(400,{'error':str(ex)})
        except (OSError,RuntimeError): return self._send(500,{'error':'Operation unavailable or access denied. No escalation attempted.'})
        except (TypeError,KeyError,AttributeError,OverflowError): return self._send(400,{'error':'Invalid request or malformed local data.'})

def main():
    if os.name!='nt':
        print('StorageSentry production mode is Windows-only. Run test_core.py for isolated tests.')
        return 1
    # Reject elevated execution: the cleaner never requests or needs admin privileges.
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        print('For safety, restart StorageSentry as a normal user, not Administrator.')
        return 1
    log_dir=Path(os.environ['USERPROFILE'])/'AppData'/'Local'/'StorageSentry'/'logs'
    engine=Auditor(log_dir=log_dir,cleanup_enabled=qa_passed() and os.environ.get('STORAGESENTRY_STARTUP_VERIFIED')=='1')
    token=secrets.token_urlsafe(32)
    with LocalServer(engine,token) as server:
        url=server.origin+'/#'+token
        print('Native cleanup gate:', 'UNLOCKED (fixture QA passed)' if engine.cleanup_enabled else 'LOCKED — launch START.cmd for verified startup')
        print('StorageSentry is local-only. Leave this window open; use Exit in the UI when done.')
        print('Open this local session URL if the browser did not open automatically:\n'+url)
        try: webbrowser.open(url)
        except Exception: pass
        try: server.serve_forever(poll_interval=.3)
        except KeyboardInterrupt:
            engine.cancel.set()
            # Let the current snapshot operation finish/stop before process exits.
            while engine.status()['phase'] in ('scanning','cleaning'): time.sleep(.1)
    print('StorageSentry closed.')
    return 0

if __name__=='__main__': sys.exit(main())
