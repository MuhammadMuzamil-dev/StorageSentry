"""StorageSentry: bounded metadata-only audit and snapshot-gated cleanup."""
from __future__ import annotations
import os, stat, time, secrets, shutil, json, threading, subprocess, datetime
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

REPARSE = 0x400
HIDDEN_SYSTEM = 0x2 | 0x4
MAX_FILES = 250_000
MAX_DEPTH = 64
MAX_DISCOVERY_SECONDS = 180
PLAN_TTL = 300
MAX_PLAN_FILES = 200
MAX_PROBE_FILES = 1000
DENY_NAMES = {
    'my cv & gd', 'desktop', 'documents', 'downloads', 'pictures', 'videos',
    'music', 'onedrive', 'dropbox', 'icloud drive', 'appdata', 'users',
    'windows', 'program files', 'program files (x86)', 'programdata',
    'system volume information', '$recycle.bin', 'recovery', 'boot',
    '.ssh', '.gnupg', '.git', '.aws', '.azure', '.kube', '.docker',
    'credentials', 'secrets', 'passwords', 'vault', 'user data', 'backup', 'backups',
    'private', 'confidential', 'certificates', 'security', 'wallet', 'wallets', '.config',
    '.npmrc', '.pypirc', '.netrc', 'crashdumps', 'system32', 'syswow64'
}
# Even a cache subdirectory may contain links or confidential-looking artifacts.
# Do not traverse these tokens inside any scanned root.
INNER_DENY = DENY_NAMES | {'login data', 'cookies', 'web data', 'local storage',
                          'indexeddb', 'session storage', 'service worker'}
SKIP_SUFFIXES = {'.pem', '.key', '.pfx', '.p12', '.kdbx', '.env', '.vhd', '.vhdx', '.iso'}

def norm(p): return os.path.normcase(os.path.abspath(os.fspath(p)))
def within(p, root):
    try: return os.path.commonpath([norm(p), norm(root)]) == norm(root)
    except (ValueError, OSError): return False

def path_chain_safe(p):
    """No symlinks / junctions / reparse points in any existing ancestor."""
    try:
        for part in reversed((Path(p), *Path(p).parents)):
            s = part.lstat()
            if stat.S_ISLNK(s.st_mode) or getattr(s, 'st_file_attributes', 0) & REPARSE:
                return False
        return True
    except OSError: return False

def protected(p):
    # Explicit user safeguard, independent of profile location or case.
    return any(part.rstrip(' .').casefold() == 'my cv & gd' for part in Path(p).parts)

def is_regular(s): return stat.S_ISREG(s.st_mode) and not (getattr(s,'st_file_attributes',0)&REPARSE)

def blocked_name(name, deep=False):
    n=name.rstrip(' .').casefold()
    if n in INNER_DENY or n.startswith(('onedrive - ', '.env', 'password', 'credential', 'secret', 'token-', 'private-', 'confidential-')):
        return True
    return Path(n).suffix in (SKIP_SUFFIXES|{'.dmp'}) if not deep else Path(n).suffix in {'.pem','.key','.pfx','.p12','.kdbx','.env','.dmp'}

@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    path: Path
    mode: str # auto, manual, info
    note: str
    min_age_days: float = 1
    extensions: tuple[str,...] = ()
    action: str = ''

@dataclass(frozen=True)
class FileRecord:
    path: Path
    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int
    nlink: int
    birth_ns: int = 0
    @classmethod
    def from_stat(cls,p,s):
        return cls(p,s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,getattr(s,'st_birthtime_ns',s.st_ctime_ns if os.name=='nt' else 0))
    def matches(self,s):
        return (is_regular(s) and s.st_dev==self.dev and s.st_ino==self.ino
                and s.st_size==self.size and s.st_mtime_ns==self.mtime_ns
                and s.st_ctime_ns==self.ctime_ns and s.st_nlink==self.nlink==1
                and (not self.birth_ns or getattr(s,'st_birthtime_ns',s.st_ctime_ns)==self.birth_ns)
                and self.ino != 0)

def windows_rules():
    """Only known, exact cache subtrees. Ignore environment redirects outside profile."""
    profile=Path(os.environ['USERPROFILE'])
    local=profile/'AppData'/'Local'
    roam=profile/'AppData'/'Roaming'
    win=Path(os.environ.get('SystemRoot',r'C:\Windows'))
    rules=[
        Rule('npm','npm package cache',local/'npm-cache'/'_cacache','manual','Use npm’s supported command; do not manually remove opaque cache entries.',action='npm cache clean --force'),
        Rule('npx','npm executable cache',local/'npm-cache'/'_npx','info','May contain active npx tools. Retain unless you independently verify no tools need it.'),
        Rule('pip','Python pip package cache',local/'pip'/'Cache','manual','Official purge command removes cached packages, not installed packages.',action='py -m pip cache purge'),
        Rule('uv','Python uv package cache',local/'uv'/'cache','manual','Use supported prune command; uv may recreate cached environments. No direct deletion.',action='uv cache prune'),
        Rule('electron','Electron downloaded archives',local/'electron'/'Cache','auto','Only ZIP/7z archives older than 24 hours, single-link and unchanged. Close installers/builds first.',1,('.zip','.7z')),
        Rule('vscode-vsix','VS Code extension installer archives',roam/'Code'/'CachedExtensionVSIXs','auto','Only .vsix archives older than 24 hours. Close VS Code; offline reinstall may require a download.',1,('.vsix',)),
        Rule('vscode-cache','VS Code web cache',roam/'Code'/'Cache','info','Read-only; retain while VS Code is running.'),
        Rule('vscode-data','VS Code compiled cache',roam/'Code'/'CachedData','info','Read-only; retain while VS Code is running.'),
        Rule('user-temp','User temp (old .tmp/.temp only)',local/'Temp','auto','Only individual .tmp/.temp files with modification and creation/change timestamps older than 7 days. Recent logs and all other extensions are excluded. Age is not proof of inactivity.',7,('.tmp','.temp')),
        Rule('windows-temp','Windows temporary files',win/'Temp','manual','Use Windows Storage > Temporary files; do not manually touch protected Windows folders.',action='Windows Storage settings'),
        Rule('update','Windows Update downloads',win/'SoftwareDistribution'/'Download','manual','Managed by Windows; use built-in Storage settings, not manual deletion.',action='Windows Storage settings'),
        Rule('shader','DirectX shader cache',local/'D3DSCache','manual','Use Windows Temporary files > DirectX Shader Cache.',action='Windows Storage settings'),
        Rule('electron-builder','Electron Builder downloads',local/'electron-builder'/'Cache','auto','Only old .zip/.7z archives; close all builds and installers. Dependencies may need redownloading.',1,('.zip','.7z')),
        Rule('npm-logs','npm diagnostic logs',local/'npm-cache'/'_logs','manual','Diagnostic logs may be useful for troubleshooting. Review locally, do not delete active logs.'),

        Rule('yarn','Yarn download cache',local/'Yarn'/'Cache','manual','Confirm the package manager version and cache location before cleanup.',action='yarn cache clean'),
        Rule('pnpm','pnpm store',local/'pnpm'/'store','manual','Use the package manager; prune can require future redownloads.',action='pnpm store prune'),
        Rule('playwright','Playwright browser binaries',local/'ms-playwright','info','Can be required by active automation. Not eligible for deletion.'),
        Rule('puppeteer','Puppeteer browser binaries',profile/'.cache'/'puppeteer','info','Can be required by active automation. Not eligible for deletion.'),
        Rule('gradle','Gradle dependency cache',profile/'.gradle'/'caches','info','May support offline builds; not eligible for direct cleanup.'),
        Rule('nuget','NuGet HTTP cache',local/'NuGet'/'v3-cache','info','Read-only; package-manager-specific management recommended.'),
    ]
    for browser,base in [('Chrome',local/'Google'/'Chrome'/'User Data'),('Edge',local/'Microsoft'/'Edge'/'User Data')]:
        profiles=[]
        if path_chain_safe(base):
            try:
                with os.scandir(base) as entries:
                    for ent in entries:
                        # Name-only profile identification; never inspect cookies/history/settings.
                        if ent.name=='Default' or (ent.name.startswith('Profile ') and ent.name[8:].isdigit()):
                            if ent.is_dir(follow_symlinks=False) and path_chain_safe(Path(ent.path)):
                                profiles.append(ent.name)
            except OSError: pass
        for profile_name in sorted(profiles)[:30]:
            for cache in ('Cache','Code Cache','GPUCache'):
                rid=browser.lower()+'-'+profile_name.replace(' ','-').lower()+'-'+cache.replace(' ','-').lower()
                rules.append(Rule(rid,f'{browser} {profile_name}: {cache}',base/profile_name/cache,'manual',
                       'Browser controls: select Cached images and files only; leave cookies and passwords unchecked.',
                       action='chrome://settings/clearBrowserData' if browser=='Chrome' else 'edge://settings/clearBrowserData'))
    return rules

def candidate_metadata(p, cached, rule, cutoff, *, windows=None, stat_fn=None):
    """Never trust Windows DirEntry.stat identity (three zero fields by design).
    Only query actual file metadata after cheap age/extension safety checks.
    Returns a primary deterministic reason and, if eligible, fresh metadata.
    """
    if windows is None: windows=os.name=='nt'
    if stat_fn is None: stat_fn=lambda path:os.stat(path,follow_symlinks=False)
    def basic(st):
        attrs=getattr(st,'st_file_attributes',0)
        if not is_regular(st) or attrs&(REPARSE|0x2|0x4|0x1000|0x40000|0x400000): return 'protected_attribute'
        if max(st.st_mtime_ns,st.st_ctime_ns,getattr(st,'st_birthtime_ns',st.st_ctime_ns))>cutoff: return 'age'
        if p.suffix.casefold() not in rule.extensions: return 'extension'
        if attrs&1: return 'readonly_attribute'
        return None
    reason=basic(cached)
    if reason: return reason,None
    try:
        actual=stat_fn(p) if windows else cached
    except OSError:
        return 'identity_unavailable',None
    reason=basic(actual)
    if reason: return reason,None
    if (actual.st_size,actual.st_mtime_ns,actual.st_ctime_ns)!=(cached.st_size,cached.st_mtime_ns,cached.st_ctime_ns):
        return 'changed_during_scan',None
    if actual.st_ino==0 or actual.st_nlink<1: return 'identity_unavailable',None
    if actual.st_nlink!=1: return 'hard_link',None
    return 'candidate',actual

def scan_rule(rule, cancel, deadline, *, max_files=MAX_FILES, max_depth=MAX_DEPTH, discovery=False, exclusions=()):
    """Return aggregate metadata plus in-memory manifest. No file contents read."""
    root=rule.path
    row={'id':rule.id,'label':rule.label,'path':str(root),'mode':rule.mode,'note':rule.note,
         'action':rule.action,'bytes':0,'files':0,'eligible_bytes':0,'eligible_files':0,
         'skipped':0,'errors':0,'status':'complete','eligibility_reasons':{},'withheld_candidates':0}
    manifest=[]
    if protected(root) or any(within(root,x) for x in exclusions):
        row.update(status='protected', mode='info')
        return row,manifest
    if not path_chain_safe(root.parent):
        row.update(status='protected or inaccessible',mode='info'); return row,manifest
    try: root_stat=root.lstat()
    except FileNotFoundError:
        row['status']='not present'; return row,manifest
    except OSError:
        row.update(status='protected or inaccessible',mode='info'); return row,manifest
    if not path_chain_safe(root) or not stat.S_ISDIR(root_stat.st_mode) or (os.name=='nt' and protected(os.path.realpath(root))):
        row.update(status='protected or inaccessible',mode='info'); return row,manifest
    cutoff=time.time_ns()-int(rule.min_age_days*86400*1e9)
    stack=[(root,0)]
    visited=0
    # Limit both directory entries and runtime. No recursion through reparse points.
    while stack:
        if cancel.is_set() or time.monotonic()>deadline or visited>=max_files:
            row['status']='partial'; break
        folder,depth=stack.pop()
        if depth>max_depth or not path_chain_safe(folder):
            row['skipped']+=1; row['status']='partial'; continue
        try:
            with os.scandir(folder) as it:
                for ent in it:
                    visited+=1
                    if cancel.is_set() or time.monotonic()>deadline or visited>=max_files:
                        row['status']='partial'; break
                    p=Path(ent.path)
                    if blocked_name(ent.name,discovery) or protected(p) or not within(p,root) or any(within(p,x) for x in exclusions):
                        row['skipped']+=1; continue
                    try:
                        s=ent.stat(follow_symlinks=False)
                        attrs=getattr(s,'st_file_attributes',0)
                        if stat.S_ISLNK(s.st_mode) or attrs&REPARSE or (discovery and attrs&HIDDEN_SYSTEM):
                            row['skipped']+=1; continue
                        if stat.S_ISDIR(s.st_mode):
                            stack.append((p,depth+1)); continue
                        if not is_regular(s):
                            row['skipped']+=1; continue
                        row['files']+=1; row['bytes']+=s.st_size
                        # Count metadata-only decisions, using exactly the existing predicates.
                        # Each measured file gets one primary reason; excluded entries are separate.
                        if rule.mode!='auto': reason='manual' if rule.mode=='manual' else 'read_only'
                        else:
                            reason,actual=candidate_metadata(p,s,rule,cutoff)
                            if reason=='candidate': manifest.append(FileRecord.from_stat(p,actual))
                        counts=row['eligibility_reasons']
                        counts[reason]=counts.get(reason,0)+1
                    except OSError: row['errors']+=1
        except OSError: row['errors']+=1
    if row['errors'] or row['status']!='complete':
        row['status']='partial' if row['status']=='complete' else row['status']
        row['withheld_candidates']=len(manifest)
        manifest=[]  # Fail closed: a partial category is never cleanable.
    row['eligible_files']=len(manifest)
    row['eligible_bytes']=sum(x.size for x in manifest)
    return row,manifest

def volume_overview(include_removable=False):
    """Native Windows fixed and optionally removable drives; never network/optical."""
    if os.name!='nt': return []
    import ctypes as c
    from ctypes import wintypes as w
    k=c.WinDLL('kernel32',use_last_error=True)
    k.GetLogicalDrives.restype=w.DWORD
    k.GetDriveTypeW.argtypes=[w.LPCWSTR]; k.GetDriveTypeW.restype=w.UINT
    k.GetVolumeNameForVolumeMountPointW.argtypes=[w.LPCWSTR,w.LPWSTR,w.DWORD]
    drives=[]; seen=set(); mask=k.GetLogicalDrives()
    for i in range(26):
        if not mask&(1<<i): continue
        root=chr(65+i)+':\\'
        dtype=k.GetDriveTypeW(root)
        if dtype!=3 and not (include_removable and dtype==2): continue
        try:
            buf=c.create_unicode_buffer(1024)
            ok=k.GetVolumeNameForVolumeMountPointW(root,buf,len(buf))
            # Mount aliases are deduplicated if a volume GUID is available.
            ident=buf.value.casefold() if ok else 'letter:'+root
            if ident in seen: continue
            seen.add(ident)
            v=shutil.disk_usage(root)
            drives.append({'drive':root,'total':v.total,'free':v.free,'used':v.used,'drive_type':'removable' if dtype==2 else 'fixed'})
        except OSError: continue
    return drives

def system_metrics():
    """CIM is a read-only metadata query, not an elevated command."""
    if os.name!='nt': return {'status':'Windows metrics unavailable on test OS'}
    cmd=("$ErrorActionPreference='Stop';$o=Get-CimInstance Win32_OperatingSystem;"
         "$p=@(Get-CimInstance Win32_PageFileUsage);"
         "[pscustomobject]@{ram_total=[int64]$o.TotalVisibleMemorySize*1024;"
         "ram_free=[int64]$o.FreePhysicalMemory*1024;"
         "pagefile_allocated=([int64](($p|Measure-Object AllocatedBaseSize -Sum).Sum))*1048576;"
         "pagefile_used=([int64](($p|Measure-Object CurrentUsage -Sum).Sum))*1048576}|ConvertTo-Json -Compress")
    try:
        p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',cmd],
            capture_output=True,text=True,timeout=15,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        data=json.loads(p.stdout)
        if p.returncode or not isinstance(data,dict): raise ValueError()
        return data
    except (OSError,subprocess.SubprocessError,ValueError): return {'status':'CIM metrics unavailable; no elevation attempted'}


def custom_allowed(p,volumes,profile):
    # Explicit subfolders only; never whole volume, whole profile, browser data, or protected names.
    if not p.is_absolute() or protected(p) or '..' in p.parts:
        return False
    drive=next((Path(v['drive']) for v in volumes if within(p,v['drive'])),None)
    if drive is None or norm(p)==norm(drive): return False
    try:
        if within(p,profile):
            rel=p.relative_to(profile)
            names=[x.casefold() for x in rel.parts]
            if not names: return False
            # A deliberately chosen child of Desktop/Documents/Downloads is allowed, never the parent.
            if names[0] in {'desktop','documents','downloads'}:
                if len(names)<2: return False
                names=names[1:]
            return not any(blocked_name(n,True) or n.startswith('.') for n in names)
        rel=p.relative_to(drive)
        return not any(blocked_name(n,True) or n.startswith(('.','$')) for n in rel.parts)
    except (ValueError,OSError): return False

def discover(volumes,cancel,progress,exclusions=(),custom_paths=(),include_roots=True):
    """Read-only aggregate top-level folders of fixed drives; protected trees skipped."""
    deadline=time.monotonic()+MAX_DISCOVERY_SECONDS
    rows=[]; skipped=0
    for vol in (volumes if include_roots else []):
        root=Path(vol['drive'])
        if cancel.is_set() or time.monotonic()>deadline: break
        try:
            with os.scandir(root) as entries:
                for ent in entries:
                    if cancel.is_set() or time.monotonic()>deadline: break
                    if blocked_name(ent.name,True) or ent.name.startswith(('$','.')):
                        skipped+=1; continue
                    try:
                        s=ent.stat(follow_symlinks=False)
                        if not stat.S_ISDIR(s.st_mode) or getattr(s,'st_file_attributes',0)&(REPARSE|HIDDEN_SYSTEM):
                            skipped+=1; continue
                        p=Path(ent.path)
                        if protected(p) or not path_chain_safe(p) or any(within(p,x) for x in exclusions): skipped+=1; continue
                        progress('Read-only discovery: '+str(p))
                        rule=Rule('discovery-'+str(len(rows)),ent.name,p,'info','Metadata-only; no automatic cleanup for discovery.')
                        row,_=scan_rule(rule,cancel,deadline,max_files=100_000,discovery=True,exclusions=exclusions)
                        rows.append(row)
                    except OSError: skipped+=1
        except OSError: skipped+=1
    # Explicit paths are read-only and never become cleanup rules.
    profile=Path(os.environ.get('USERPROFILE',str(Path.home())))
    for p in custom_paths:
        row_id='custom-'+str(len(rows))
        if cancel.is_set() or time.monotonic()>deadline: break
        rule=Rule(row_id,'Selected folder',p,'info','Explicit metadata-only inspection; never eligible for automatic deletion.')
        if not custom_allowed(p,volumes,profile) or any(within(p,x) for x in exclusions):
            rows.append({'id':row_id,'label':'Selected folder (blocked)','path':str(p),'mode':'info','status':'protected',
                         'note':'Path excluded by privacy policy','action':'','bytes':0,'files':0,'eligible_files':0,'eligible_bytes':0,'errors':0,'skipped':0})
            continue
        progress('Read-only selected folder')
        row,_=scan_rule(rule,cancel,deadline,max_files=100_000,discovery=True,exclusions=exclusions)
        rows.append(row)
    rows.sort(key=lambda r:r['bytes'],reverse=True)
    return rows, {'skipped_roots':skipped,'partial':cancel.is_set() or time.monotonic()>deadline or any(r['status']=='partial' for r in rows)}

def safe_unlink_test(record, root):
    """Test-platform only; production Windows must use the handle-based method below."""
    if not within(record.path,root) or protected(record.path) or not path_chain_safe(record.path):
        return 'blocked'
    try:
        if not record.matches(record.path.lstat()): return 'changed'
        os.unlink(record.path)
        return 'deleted'
    except FileNotFoundError: return 'changed'
    except OSError: return 'locked_or_denied'

def windows_file_operation(record,root,delete=False,diagnostic=False):
    """Exact-handle Windows operation. No forced access, no pathname-delete fallback."""
    def result(status,stage,error=0):
        return {'outcome':status,'stage':stage,'winerror':int(error or 0)} if diagnostic else status
    if os.name!='nt': return result('blocked','platform')
    if not within(record.path,root) or protected(record.path) or not path_chain_safe(record.path):
        return result('blocked','path or ancestry')
    try:
        if not record.matches(record.path.lstat()): return result('changed','snapshot')
    except OSError as exc:return result('changed','snapshot unavailable',getattr(exc,'winerror',0))
    import ctypes as c
    from ctypes import wintypes as w
    k=c.WinDLL('kernel32',use_last_error=True)
    class Info(c.Structure):
        _fields_=[('attr',w.DWORD),('created',w.FILETIME),('accessed',w.FILETIME),('written',w.FILETIME),
                  ('serial',w.DWORD),('size_hi',w.DWORD),('size_lo',w.DWORD),
                  ('links',w.DWORD),('index_hi',w.DWORD),('index_lo',w.DWORD)]
    class Disposition(c.Structure): _fields_=[('delete',c.c_ubyte)]
    k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
    k.CreateFileW.restype=w.HANDLE
    k.GetFileInformationByHandle.argtypes=[w.HANDLE,c.POINTER(Info)]
    k.GetFileInformationByHandle.restype=w.BOOL
    k.GetFinalPathNameByHandleW.argtypes=[w.HANDLE,w.LPWSTR,w.DWORD,w.DWORD]
    k.GetFinalPathNameByHandleW.restype=w.DWORD
    k.SetFileInformationByHandle.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD]
    k.SetFileInformationByHandle.restype=w.BOOL
    k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
    # DELETE + READ_ATTRIBUTES; exclusive sharing; OPEN_EXISTING, OPEN_REPARSE_POINT.
    h=k.CreateFileW(str(record.path),0x10000|0x80,0,None,3,0x00200000,None)
    if h in (None,c.c_void_p(-1).value): return result('locked_or_denied','open exclusive handle',c.get_last_error())
    marked=False;closed=False;close_error=0
    try:
        info=Info();buf=c.create_unicode_buffer(32768)
        if not k.GetFileInformationByHandle(h,c.byref(info)):return result('locked_or_denied','file handle metadata',c.get_last_error())
        n=k.GetFinalPathNameByHandleW(h,buf,len(buf),0)
        if not n or n>=len(buf):return result('blocked','canonical path',c.get_last_error())
        final=buf.value
        if final.startswith('\\\\?\\UNC\\'):return result('blocked','network path')
        if final.startswith('\\\\?\\'):final=final[4:]
        if norm(final)!=norm(record.path) or not within(final,root) or protected(final):return result('blocked','canonical path mismatch')
        if info.attr&(REPARSE|0x10|1|2|4|0x1000|0x40000|0x400000) or info.links!=1:return result('blocked','attributes or hard links')
        ino=(info.index_hi<<32)|info.index_lo;size=(info.size_hi<<32)|info.size_lo
        stamp=lambda ft:((ft.dwHighDateTime<<32)|ft.dwLowDateTime)*100-11644473600000000000
        if ino!=record.ino or size!=record.size or abs(stamp(info.written)-record.mtime_ns)>100 or (record.birth_ns and abs(stamp(info.created)-record.birth_ns)>100):
            return result('changed','handle identity or timestamps')
        if not path_chain_safe(record.path.parent):return result('blocked','parent changed')
        if not delete:return result('verified','exclusive handle verified')
        disposition=Disposition(True)
        if not k.SetFileInformationByHandle(h,4,c.byref(disposition),c.sizeof(disposition)):
            return result('locked_or_denied','mark delete disposition',c.get_last_error())
        marked=True
    finally:
        closed=bool(k.CloseHandle(h))
        if not closed:close_error=c.get_last_error()
    if not marked or not closed:return result('not_confirmed','close deletion handle',close_error)
    # Verify absence without swallowing access-denied (Path.exists may hide it).
    try:
        current=record.path.lstat()
    except FileNotFoundError:return result('deleted','path absent after handle close')
    except OSError as exc:return result('not_confirmed','verify deletion',getattr(exc,'winerror',0))
    if (current.st_dev,current.st_ino)!=(record.dev,record.ino):
        return result('recreated','different file now occupies path; not removed')
    return result('not_confirmed','original path still present')

def windows_probe(record,root):
    return windows_file_operation(record,root,False)

def windows_unlink(record,root):
    return windows_file_operation(record,root,True)

def windows_cleanup_result(record,root):
    return windows_file_operation(record,root,True,diagnostic=True)

def fixture_probe(record,root):
    if not within(record.path,root) or protected(record.path) or not path_chain_safe(record.path): return 'blocked'
    try: return 'verified' if record.matches(record.path.lstat()) else 'changed'
    except OSError: return 'locked_or_denied'

def verify_manifest(row, manifest, rule, probe, cancel):
    """Only native-verified candidates are presented as eligible; bounded and fail closed."""
    row['policy_matched_files']=len(manifest)
    row['policy_matched_bytes']=sum(f.size for f in manifest)
    good=[]; deadline=time.monotonic()+12
    counts=row['eligibility_reasons']
    for idx,rec in enumerate(manifest):
        if idx>=MAX_PROBE_FILES or cancel.is_set() or time.monotonic()>deadline:
            key='probe_budget'; counts[key]=counts.get(key,0)+len(manifest)-idx
            break
        result=probe(rec,rule.path)
        if result=='verified':good.append(rec)
        else:
            key='native_'+(result if result in ('changed','blocked','locked_or_denied') else 'blocked')
            counts[key]=counts.get(key,0)+1
    counts['candidate']=len(good)
    row['eligible_files']=len(good); row['eligible_bytes']=sum(f.size for f in good)
    return good

class Auditor:
    def __init__(self,rules_factory=windows_rules,volumes=volume_overview,metrics=system_metrics,
                 unlink=windows_unlink,log_dir=None,cleanup_enabled=True,probe=None):
        self.rules_factory=rules_factory; self.volumes_fn=volumes; self.metrics_fn=metrics; self.unlink=unlink
        self.probe=probe or (windows_probe if unlink is windows_unlink else fixture_probe)
        self.log_dir=Path(log_dir) if log_dir else None
        self.cleanup_enabled=bool(cleanup_enabled)
        self.lock=threading.RLock(); self.cancel=threading.Event(); self.state={'phase':'idle','message':'Ready','rows':[],'drives':[],'discovery':[],'cleanup_enabled':self.cleanup_enabled}
        self.manifests={}; self.rules={}; self.plan=None; self.scan_id=None; self.exclusions=()
    def status(self):
        with self.lock: return json.loads(json.dumps(self.state))
    def _progress(self,msg):
        with self.lock: self.state['message']=msg
    def _log(self,kind,payload):
        if not self.log_dir: return
        try:
            parent=next((p for p in (self.log_dir,*self.log_dir.parents) if p.exists()),None)
            if protected(self.log_dir) or parent is None or not path_chain_safe(parent): raise OSError()
            self.log_dir.mkdir(parents=True,exist_ok=True)
            if not path_chain_safe(self.log_dir): raise OSError()
            path=self.log_dir/(datetime.date.today().isoformat()+'.jsonl')
            if path.exists() and (not path_chain_safe(path) or not is_regular(path.lstat()) or path.stat().st_nlink!=1 or path.stat().st_size>5_000_000): raise OSError()
            with path.open('a',encoding='utf-8') as f:
                f.write(json.dumps({'time':datetime.datetime.now().astimezone().isoformat(),'event':kind,**payload},ensure_ascii=False)+'\n')
        except OSError:
            with self.lock: self.state['log_warning']='Local log unavailable; session results still visible.'
    def _record(self,kind):
        s=self.status()
        # No individual filenames. Exact candidate folders stay local in UI and report.
        payload={k:s.get(k) for k in ('scan_id','drives','metrics','rows','discovery_status','cleanup')}
        payload['phase']=s.get('phase')
        if payload.get('cleanup'):payload['cleanup'].pop('file_results',None)
        payload['hierarchy_summary']=[{k:v for k,v in item.items() if k not in ('tree','largest_types','largest_folders')} for item in s.get('hierarchy',[])]
        self._log(kind,payload)
    def start_scan(self,deep=False,exclusions=(),custom_paths=(),deep_budget='standard',include_removable=False,allocation=False):
        with self.lock:
            if self.state['phase'] in ('scanning','cleaning'): raise ValueError('Another job is running.')
            self.cancel.clear(); self.scan_id=secrets.token_hex(16); self.plan=None; self.exclusions=tuple(exclusions)
            self.include_removable=bool(deep and include_removable)
            self.manifests={}; self.rules={}
            self.state={'phase':'scanning','message':'Preparing metadata audit','scan_id':self.scan_id,
                        'rows':[],'drives':[],'discovery':[],'cleanup_enabled':self.cleanup_enabled}
            threading.Thread(target=self._scan,args=(deep,exclusions,custom_paths,deep_budget,allocation),daemon=True).start()
    def _volumes(self):
        return self.volumes_fn(getattr(self,'include_removable',False)) if self.volumes_fn is volume_overview else self.volumes_fn()
    def _scan(self,deep,exclusions,custom_paths,deep_budget,allocation):
        try:
            drives=self._volumes()
            with self.lock: self.state['drives']=drives
            self._progress('Reading Windows memory diagnostics')
            metrics=self.metrics_fn()
            with self.lock: self.state['metrics']=metrics
            for rule in self.rules_factory():
                if self.cancel.is_set(): break
                if os.name=='nt' and self.unlink is windows_unlink and not any(within(rule.path,d['drive']) for d in drives):
                    continue
                self._progress('Checking '+rule.label)
                row,mf=scan_rule(rule,self.cancel,time.monotonic()+60,exclusions=exclusions)
                if rule.mode=='auto' and row['status']=='complete': mf=verify_manifest(row,mf,rule,self.probe,self.cancel)
                with self.lock:
                    self.rules[rule.id]=rule; self.manifests[rule.id]=mf
                    self.state['rows'].append(row)
            if deep and not self.cancel.is_set():
                from deep_audit import audit_volume, managed_areas
                with self.lock: self.state.update(hierarchy=[],deep_status='running')
                for vol in drives:
                    if self.cancel.is_set(): break
                    item=audit_volume(vol,self.cancel,self._progress,exclusions,budget=deep_budget,allocation=allocation)
                    with self.lock: self.state['hierarchy'].append(item)
                if not self.cancel.is_set() and os.name=='nt':
                    with self.lock: self.state['managed_areas']=[]
                    for item in managed_areas(drives,self.cancel,self._progress,exclusions,budget=deep_budget):
                        with self.lock: self.state['managed_areas'].append(item)
                with self.lock: self.state['deep_status']='cancelled' if self.cancel.is_set() else 'finished'
            if custom_paths and not self.cancel.is_set():
                from deep_audit import audit_volume
                profile=Path(os.environ.get('USERPROFILE',str(Path.home())))
                with self.lock: self.state['custom_hierarchy']=[]
                for p in custom_paths:
                    if self.cancel.is_set():break
                    if not custom_allowed(p,drives,profile) or any(within(p,x) for x in exclusions) or not path_chain_safe(p):
                        item={'drive':str(p),'status':'blocked by privacy policy','stop_reason':'excluded or inaccessible','tree':None}
                    else:
                        item=audit_volume({'drive':str(p)},self.cancel,self._progress,exclusions,budget=deep_budget,allocation=allocation)
                    with self.lock: self.state['custom_hierarchy'].append(item)
            with self.lock:
                self.state['drives']=self._volumes()
                phase='cancelled' if self.cancel.is_set() else 'ready'
                if phase=='cancelled': self.manifests={}
                self.state.update(phase=phase,message='Read-only audit finished' if phase=='ready' else 'Scan cancelled; rescan before cleanup')
                self._record('audit')
        except Exception:
            with self.lock:
                self.manifests={};self.state.update(phase='error',message='Audit interrupted; no cleanup is permitted.')
    def create_plan(self,scan_id,ids):
        with self.lock:
            if not self.cleanup_enabled: raise ValueError('Cleanup is locked until Windows fixture tests pass. Run RUN_TESTS.cmd.')
            if self.state['phase']!='ready' or scan_id!=self.scan_id: raise ValueError('Rescan before planning.')
            if not isinstance(ids,list) or not ids or len(ids)>200 or not all(isinstance(i,str) for i in ids) or len(set(ids))!=len(ids):
                raise ValueError('Select one or more distinct eligible rows.')
            if any(i not in self.rules or self.rules[i].mode!='auto' or not self.manifests.get(i) for i in ids):
                raise ValueError('Selection contains a non-eligible row.')
            if len({norm(self.rules[i].path) for i in ids})!=len(ids): raise ValueError('Duplicate paths.')
            roots=[self.rules[i].path for i in ids]
            for i,r in enumerate(roots):
                if any(i!=j and within(r,s) for j,s in enumerate(roots)): raise ValueError('Overlapping roots.')
            self.plan=None
            files=[]; records={}; rows=[]; rejected=0; attempted=0
            total=sum(len(self.manifests[i]) for i in ids)
            deadline=time.monotonic()+15
            for i in ids:
                rule=self.rules[i]; batch=[]
                for rec in self.manifests[i]:
                    if attempted>=MAX_PLAN_FILES or time.monotonic()>deadline:break
                    attempted+=1
                    if self.probe(rec,rule.path)!='verified': rejected+=1;continue
                    fid=secrets.token_hex(12);records[fid]=(i,rec);batch.append(rec)
                    stamp=lambda ns:datetime.datetime.fromtimestamp(ns/1e9).astimezone().isoformat(timespec='seconds')
                    files.append({'id':fid,'rule_id':i,'path':str(rec.path),'bytes':rec.size,
                                  'modified':stamp(rec.mtime_ns),'created_or_changed':stamp(rec.ctime_ns),
                                  'created':stamp(rec.birth_ns) if rec.birth_ns else None,'links':rec.nlink,'min_age_days':rule.min_age_days})
                if batch: rows.append({'id':i,'label':rule.label,'path':str(rule.path),'files':len(batch),'bytes':sum(f.size for f in batch)})
            if not records:raise ValueError('No files passed the fresh native preview checks. Rescan.')
            self.plan={'token':secrets.token_urlsafe(32),'records':records,'expires':time.monotonic()+PLAN_TTL,'scan_id':scan_id}
            self._log('preview',{'scan_id':scan_id,'files':len(records),'rejected':rejected})
            return {'token':self.plan['token'],'rows':rows,'files':files,'rejected':rejected,'remaining':total-attempted,'expires_seconds':PLAN_TTL}
    def start_cleanup(self,token,phrase,file_ids=None):
        with self.lock:
            if not self.cleanup_enabled: raise ValueError('Cleanup is locked until Windows fixture tests pass.')
            if self.state['phase']!='ready' or not self.plan or not isinstance(token,str) or phrase!='CLEAN SELECTED':
                raise ValueError('A valid preview and exact confirmation are required.')
            if not secrets.compare_digest(token,self.plan['token']) or self.plan['expires']<time.monotonic():
                raise ValueError('Preview is invalid or expired; preview again.')
            records=self.plan['records']
            if file_ids is None: raise ValueError('Select exact preview files.')
            if not isinstance(file_ids,list) or not file_ids or len(file_ids)>MAX_PLAN_FILES or not all(isinstance(i,str) for i in file_ids) or len(set(file_ids))!=len(file_ids) or any(i not in records for i in file_ids):
                raise ValueError('Select only distinct files included in the current preview.')
            batches={}
            for fid in file_ids:
                i,rec=records[fid];batches.setdefault(i,[]).append(rec)
            self.plan=None; self.cancel.clear()
            self.state.update(phase='cleaning',message='Validating selected snapshot; no unselected files will be touched',cleanup=None,cleanup_progress={'done':0,'total':len(file_ids)})
            self._log('cleanup_request',{'scan_id':self.scan_id,'selected':len(file_ids)})
            threading.Thread(target=self._cleanup,args=(batches,),daemon=True).start()
    def _cleanup(self,batches):
        totals=[]; before=[]; details=[];total=sum(len(v) for v in batches.values());done=0
        failed=False
        try:before=self._volumes()
        except Exception:pass
        try:
            for i,records in batches.items():
                rule=self.rules[i];root=rule.path
                stats={'id':i,'label':rule.label,'path':str(root),'selected':len(records),'deleted':0,'logical_bytes':0,
                       'changed':0,'blocked':0,'locked_or_denied':0,'not_confirmed':0,'recreated':0,'cancelled':0,'error':0}
                totals.append(stats)
                for rec in records:
                    detail={'path':str(rec.path),'rule_id':i,'bytes':rec.size,'outcome':'error','stage':'unexpected operation failure','winerror':0}
                    try:
                        if self.cancel.is_set():detail.update(outcome='cancelled',stage='cancelled before operation')
                        elif (rule.mode!='auto' or not within(rec.path,root) or protected(rec.path)
                              or any(within(rec.path,x) for x in self.exclusions)
                              or any(blocked_name(x) for x in rec.path.relative_to(root).parts)
                              or rec.path.suffix.casefold() not in rule.extensions):
                            detail.update(outcome='blocked',stage='cleanup policy')
                        elif self.unlink is windows_unlink:detail.update(windows_cleanup_result(rec,root))
                        else:detail.update(outcome=self.unlink(rec,root),stage='fixture filesystem operation')
                    except (OSError,RuntimeError,ValueError) as exc:
                        detail['winerror']=getattr(exc,'winerror',0) or 0
                    outcome=detail['outcome']
                    if outcome not in stats or outcome in ('id','label','path','selected','logical_bytes'):
                        outcome='error';detail['outcome']=outcome
                    stats[outcome]+=1
                    if outcome=='deleted':stats['logical_bytes']+=rec.size
                    details.append(detail);done+=1
                    with self.lock:
                        self.state['cleanup_progress']={'done':done,'total':total}
                        self.state['message']=f'Processed {done}/{total} selected files'
        except Exception:failed=True
        try:after=self._volumes()
        except Exception:after=before
        removed=sum(x['deleted'] for x in totals)
        with self.lock:
            self.manifests={};self.plan=None
            msg=(f'{removed} of {total} selected files confirmed removed. Rescan to refresh candidates.' if not failed
                 else 'Cleanup interrupted; inspect results and rescan.')
            if not failed and removed==0:msg='No files were removed. Review individual outcomes below; no protection was bypassed.'
            self.state.update(phase='error' if failed else 'cleaned',message=msg,drives=after,
                cleanup={'rows':totals,'before':before,'after':after,'cancelled':self.cancel.is_set(),
                         'selected':total,'removed':removed,'file_results':details,'interrupted':failed})
            self._record('cleanup')
