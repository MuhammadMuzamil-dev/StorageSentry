"""Offline release integrity, bounded repair, and isolated startup QA."""
import os, sys, stat, hashlib, tempfile, zipfile, io, subprocess
from pathlib import Path

EXPECTED_SHA256 = '1c16cd4d22aceecca5a59c5075f5c4c6776daaa1f0af5c78efe18cb6ae35d5d6'
OWNED = ('app.py','core.py','deep_audit.py','index.html','style.css','ui.js',
         'test_core.py','test_deep.py','test_ui.js','test_preflight.py','validate_windows.py',
         'test_browser.py','test_headless_windows.py')
REPARSE=0x400

def safe_dir(path):
    for p in reversed((path,*path.parents)):
        if p.name.rstrip(' .').casefold()=='my cv & gd': raise RuntimeError('Protected directory.')
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or getattr(s,'st_file_attributes',0)&REPARSE:raise RuntimeError('Unsafe directory chain.')

def safe_file(path):
    try:s=path.lstat()
    except FileNotFoundError:return False
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or getattr(s,'st_file_attributes',0)&REPARSE:
        raise RuntimeError('Unsafe application file: '+path.name)
    return True

def atomic_write(path, data):
    safe_dir(path.parent);safe_file(path)
    fd,tmp=tempfile.mkstemp(prefix='.StorageSentry-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        safe_dir(path.parent);safe_file(path)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def verify_and_repair(root,bundle,digest,owned=OWNED):
    root=Path(os.path.abspath(root));bundle=Path(bundle)
    safe_dir(root)
    if bundle.parent!=root or not safe_file(bundle):raise RuntimeError('Trusted release missing.')
    if bundle.stat().st_size>8_000_000:raise RuntimeError('Release bundle too large.')
    raw=bundle.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:raise RuntimeError('Trusted release checksum mismatch; re-extract a fresh ZIP.')
    if len(set(owned))!=len(owned) or any(Path(n).name!=n or '/' in n or '\\' in n or n in ('.','..') for n in owned):
        raise RuntimeError('Invalid release manifest.')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if len(z.namelist())!=len(owned) or set(z.namelist())!=set(owned) or any(i.file_size>2_000_000 for i in z.infolist()):
            raise RuntimeError('Unexpected release members.')
        contents={n:z.read(n) for n in owned}
    changes=[]
    # Preflight every destination before any repair.
    for n,expected in contents.items():
        dst=root/n;exists=safe_file(dst)
        if not exists:changes.append((n,None))
        elif dst.stat().st_size>2_000_000:raise RuntimeError('Unexpected oversized application file; re-extract manually.')
        else:
            current=dst.read_bytes()
            if current!=expected:changes.append((n,current))
    if changes:
        backup=root/'repair_backups'
        try:backup.mkdir()
        except FileExistsError:pass
        safe_dir(backup)
        session=Path(tempfile.mkdtemp(prefix='repair-',dir=backup))
        for n,old in changes:
            if old is not None:atomic_write(session/n,old)
        for n,_ in changes:atomic_write(root/n,contents[n])
    for n,expected in contents.items():
        if not safe_file(root/n) or (root/n).read_bytes()!=expected:raise RuntimeError('Verification after repair failed.')
    return [n for n,_ in changes]

def main():
    if os.name!='nt':print('Windows startup only.');return 1
    if sys.version_info<(3,10):print('Python 3.10+ required.');return 1
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():print('Run as a normal user, not Administrator.');return 1
    root=Path(os.path.abspath(__file__)).parent
    try:
        print('StorageSentry: checking trusted release, then isolated Windows tests...',flush=True)
        repaired=verify_and_repair(root,root/'release_payload.zip',EXPECTED_SHA256)
        print('Integrity PASS. Restored: '+(', '.join(repaired) if repaired else 'none'),flush=True)
        # Fresh test execution on every launch. No stale gate can unlock normal startup.
        result=subprocess.run([sys.executable,'-B',str(root/'validate_windows.py')],cwd=root)
        if result.returncode:raise RuntimeError('Startup QA failed. No cleanup or app launch. Re-extract if necessary.')
        if '--tests-only' in sys.argv:return 0
        env=dict(os.environ,STORAGESENTRY_STARTUP_VERIFIED='1')
        return subprocess.call([sys.executable,'-B',str(root/'app.py')],cwd=root,env=env)
    except (OSError,RuntimeError,ValueError,zipfile.BadZipFile) as exc:
        print('Startup blocked:',exc);return 1
if __name__=='__main__':sys.exit(main())
