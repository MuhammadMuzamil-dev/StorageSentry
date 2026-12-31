"""Privacy-scoped, read-only local-volume hierarchy and optional allocation audit.

No file contents, no elevation, no discovery-to-cleanup path. Each volume is
traversed once; bounded top-child summaries avoid retaining a full file index.
"""
from __future__ import annotations
import os, stat, time, threading, heapq
from pathlib import Path
from collections import Counter
from core import (REPARSE, Rule, scan_rule, path_chain_safe, protected, within,
                  blocked_name, is_regular)

# Deliberate privacy boundary: broad profile/system stores not traversed.
# Known non-sensitive cache subtrees are audited separately by the rule engine.
EXTRA_DENY={'private','confidential','credentials','certificates','security',
            'config','wallet','wallets','.config','.npmrc','.pypirc','.netrc',
            'ntuser.dat','usrclass.dat','system volume information','recovery',
            'pagefile.sys','hiberfil.sys','swapfile.sys','memory.dmp','crashdumps',
            'windows.old','system32','syswow64','catroot','catroot2','boot'}
SECRET_SUFFIX={'.pem','.key','.pfx','.p12','.kdbx','.env','.dmp'}
# Never follow reparse points, system entries, offline/cloud placeholders.
EXCLUDED_ATTRIBUTES=REPARSE|0x4|0x1000|0x40000|0x400000
LIMITS={'standard':(180,2_000_000),'extended':(900,10_000_000)}
MAX_DEPTH=96
DISPLAY_DEPTH=3
MAX_CHILDREN=8
LARGE=100*1024**2

def name_blocked(name, root_child=False):
    n=name.rstrip(' .').casefold()
    if n in EXTRA_DENY or n.startswith(('$','credential','password','secret','token-','private-','confidential-')) or Path(n).suffix in SECRET_SUFFIX:
        return True
    # Program installation folders: only non-content metadata, never cleanup.
    if root_child and n in ('program files','program files (x86)'): return False
    return blocked_name(n,True)

def file_group(name):
    ext=Path(name).suffix.casefold()
    if ext in {'.zip','.7z','.rar','.tar','.gz','.xz','.bz2'}: return 'Archives'
    if ext in {'.iso','.vhd','.vhdx','.vmdk','.qcow2','.img'}: return 'Disk images / virtual disks'
    if ext in {'.exe','.msi','.msix','.msp','.appx'}: return 'Installers / executables'
    if ext in {'.mp4','.mkv','.avi','.mov','.mp3','.wav','.jpg','.jpeg','.png','.webp','.heic'}: return 'Media'
    if ext in {'.tmp','.temp'}: return 'Temporary-looking (review only)'
    if ext in {'.dll','.sys','.lib','.so','.class','.obj','.o'}: return 'Binaries / libraries'
    return 'Other'

class AllocationReader:
    """Optional attribute-only Windows allocation query; no content access."""
    def __init__(self):
        self.seen=set()
        if os.name!='nt': return
        import ctypes as c
        from ctypes import wintypes as w
        class Standard(c.Structure):
            _fields_=[('allocation',c.c_longlong),('eof',c.c_longlong),('links',w.DWORD),('pending',c.c_ubyte),('directory',c.c_ubyte)]
        class Info(c.Structure):
            _fields_=[('attr',w.DWORD),('created',w.FILETIME),('accessed',w.FILETIME),('written',w.FILETIME),
                      ('serial',w.DWORD),('size_hi',w.DWORD),('size_lo',w.DWORD),
                      ('links',w.DWORD),('index_hi',w.DWORD),('index_lo',w.DWORD)]
        k=c.WinDLL('kernel32',use_last_error=True)
        k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
        k.CreateFileW.restype=w.HANDLE
        k.GetFileInformationByHandleEx.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD]
        k.GetFileInformationByHandleEx.restype=w.BOOL
        k.GetFileInformationByHandle.argtypes=[w.HANDLE,c.POINTER(Info)]
        k.GetFileInformationByHandle.restype=w.BOOL
        k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
        self.c=c;self.k=k;self.Standard=Standard;self.Info=Info

    def query(self,path,st):
        if os.name!='nt':
            if not hasattr(st,'st_blocks'):return None
            alloc=st.st_blocks*512; links=st.st_nlink; key=(st.st_dev,st.st_ino)
        else:
            c,k=self.c,self.k
            # READ_ATTRIBUTES only; share read/write/delete; do not open target of final reparse.
            h=k.CreateFileW(str(path),0x80,7,None,3,0x00200000,None)
            if h in (None,c.c_void_p(-1).value): return None
            try:
                info=self.Info();std=self.Standard()
                if not k.GetFileInformationByHandle(h,c.byref(info)):return None
                if info.attr&(EXCLUDED_ATTRIBUTES|0x10):return None
                # FILE_STANDARD_INFO (class 1) reports actual allocation, not a size estimate.
                if not k.GetFileInformationByHandleEx(h,1,c.byref(std),c.sizeof(std)):return None
                if std.directory or std.pending or std.eof!=st.st_size or std.allocation<0:return None
                alloc=int(std.allocation);links=int(std.links)
                key=(int(info.serial),(int(info.index_hi)<<32)|int(info.index_lo))
                if links!=info.links:return None
            finally:k.CloseHandle(h)
        if links<1 or alloc<0:return None
        if links>1:
            if not key[1]:return None
            if key in self.seen:return 0,True
            if len(self.seen)>=100_000:return None
            self.seen.add(key)
        return alloc,False

def empty_node(path):
    return {'path':str(path),'bytes':0,'files':0,'folders':0,'direct_bytes':0,'direct_files':0,
            'hidden_bytes':0,'hidden_files':0,'large_files':0,'large_bytes':0,
            'allocated_bytes':0,'allocation_unknown':0,'duplicate_links':0,
            'excluded':0,'errors':0,'depth_limited':0,'children':[],'children_count':0}

SUM_KEYS=('bytes','files','folders','hidden_bytes','hidden_files','large_files','large_bytes',
          'allocated_bytes','allocation_unknown','duplicate_links','excluded','errors','depth_limited')

def audit_volume(vol,cancel,progress,exclusions=(),*,budget='standard',allocation=False,
                 _limits=None):
    root=Path(vol['drive'])
    secs,max_entries=_limits or LIMITS[budget]
    deadline=time.monotonic()+secs
    start=time.monotonic()
    entries=0; stopped=None; groups=Counter();group_counts=Counter(); largest=[]
    alloc=AllocationReader() if allocation else None
    def stop():
        nonlocal stopped
        if stopped:return True
        if cancel.is_set():stopped='cancelled'
        elif time.monotonic()>=deadline:stopped='time limit'
        elif entries>=max_entries:stopped='entry limit'
        return stopped is not None
    def add_child(parent,child,depth):
        for k in SUM_KEYS:parent[k]+=child[k]
        parent['children_count']+=1
        if depth<DISPLAY_DEPTH:
            # Only largest children retained. Totals always include every visited child.
            children=parent['children'];children.append(child)
            children.sort(key=lambda n:(-n['bytes'],n['path'].casefold()))
            if len(children)>MAX_CHILDREN:children.pop()
    def walk(folder,depth,hidden_parent=False):
        nonlocal entries
        n=empty_node(folder)
        if stop():return n
        if depth>MAX_DEPTH:n['depth_limited']=1;return n
        if not path_chain_safe(folder):
            n['errors']=1;return n
        try:
            with os.scandir(folder) as iterator:
                for ent in iterator:
                    if stop():break
                    entries+=1
                    if entries%5000==0:
                        progress(f'Deep audit {vol["drive"]}: {entries:,} entries visited')
                    # Reject sensitive names BEFORE requesting their metadata.
                    if name_blocked(ent.name,depth==0):
                        n['excluded']+=1;continue
                    p=Path(ent.path)
                    if protected(p) or any(within(p,x) for x in exclusions):
                        n['excluded']+=1;continue
                    try:
                        s=ent.stat(follow_symlinks=False);attrs=getattr(s,'st_file_attributes',0)
                        if stat.S_ISLNK(s.st_mode) or attrs&EXCLUDED_ATTRIBUTES:
                            n['excluded']+=1;continue
                        hidden=hidden_parent or bool(attrs&2) or ent.name.startswith('.')
                        if stat.S_ISDIR(s.st_mode):
                            c=walk(p,depth+1,hidden)
                            c['folders']+=1;add_child(n,c,depth)
                            item=(c['bytes'],str(p),c['files'],depth+1,c['errors'])
                            if len(largest)<50:heapq.heappush(largest,item)
                            elif item>largest[0]:heapq.heapreplace(largest,item)
                            continue
                        if not is_regular(s):
                            n['excluded']+=1;continue
                        size=max(0,s.st_size);n['bytes']+=size;n['files']+=1
                        n['direct_bytes']+=size;n['direct_files']+=1
                        if hidden:n['hidden_bytes']+=size;n['hidden_files']+=1
                        if size>=LARGE:n['large_files']+=1;n['large_bytes']+=size
                        g=file_group(ent.name);groups[g]+=size;group_counts[g]+=1
                        if alloc:
                            try: a=alloc.query(p,s)
                            except (OSError,ValueError,OverflowError):a=None
                            if a is None:n['allocation_unknown']+=1
                            else:n['allocated_bytes']+=a[0];n['duplicate_links']+=int(a[1])
                    except OSError:n['errors']+=1
        except OSError:n['errors']+=1
        return n
    if protected(root) or (root.parent!=root and name_blocked(root.name)) or any(within(root,x) for x in exclusions):
        tree=empty_node(root);tree['excluded']=1;stopped='root excluded'
    else:
        progress(f'Deep audit {vol["drive"]}: preparing hierarchy')
        tree=walk(root,0)
    # An exact hit at an entry cap may conservatively report partial; never promise exhaustive.
    stop()
    status='partial' if stopped or tree['errors'] or tree['depth_limited'] else 'complete within allowed scope'
    return {'drive':vol['drive'],'status':status,'stop_reason':stopped or '',
            'entries':entries,'elapsed_s':round(time.monotonic()-start,2),
            'logical_bytes':tree['bytes'],'files':tree['files'],'folders':tree['folders'],
            'hidden_bytes':tree['hidden_bytes'],'hidden_files':tree['hidden_files'],
            'large_files':tree['large_files'],'large_bytes':tree['large_bytes'],
            'excluded_entries':tree['excluded'],'errors':tree['errors'],'depth_limited':tree['depth_limited'],
            'allocation_requested':bool(allocation),'allocated_bytes':tree['allocated_bytes'] if allocation else None,
            'allocation_unknown':tree['allocation_unknown'],'duplicate_links':tree['duplicate_links'],
            'os_used_bytes':vol.get('used'),'tree':tree,
            'largest_types':[{'name':g,'bytes':b,'files':group_counts[g]} for g,b in groups.most_common()],
            'largest_folders':[{'bytes':b,'path':p,'files':f,'depth':d,'errors':e} for b,p,f,d,e in sorted(largest,reverse=True)]}

def managed_areas(volumes,cancel,progress,exclusions=(),*,budget='standard'):
    """Separate protected OS-managed size hints; never cleanup. No full system/credential traversal."""
    win=Path(os.environ.get('SystemRoot',r'C:\Windows'))
    if not any(within(win,v['drive']) for v in volumes):return
    for name,label in [('WinSxS','Windows component store'),('Installer','Windows installer cache')]:
        if cancel.is_set():return
        p=win/name;progress('Read-only Windows-managed area: '+label)
        rule=Rule('managed-'+name,label,p,'info','OS-managed only; use Windows Storage settings.')
        row,_=scan_rule(rule,cancel,time.monotonic()+(60 if budget=='standard' else 180),
                        max_files=300_000 if budget=='standard' else 1_000_000,exclusions=exclusions)
        yield {k:row[k] for k in ('label','path','bytes','files','status','errors','skipped')}
    for vol in volumes:
        for name in ('pagefile.sys','hiberfil.sys','swapfile.sys'):
            if cancel.is_set():return
            p=Path(vol['drive'])/name
            if protected(p) or any(within(p,x) for x in exclusions):continue
            try:
                if not path_chain_safe(p):continue
                st=p.lstat()
                if not is_regular(st):continue
                yield {'label':name+' (OS-managed)','path':str(p),'bytes':st.st_size,'files':1,'status':'metadata only','errors':0,'skipped':0}
            except FileNotFoundError:continue
            except OSError:
                yield {'label':name+' (OS-managed)','path':str(p),'bytes':None,'files':0,'status':'unavailable','errors':1,'skipped':0}

    profile=Path(os.environ.get('USERPROFILE',str(Path.home())))
    for rel in ('AppData/Local/Docker/wsl/data/ext4.vhdx','AppData/Local/Docker/wsl/disk/docker_data.vhdx','AppData/Local/Docker/wsl/distro/ext4.vhdx'):
        if cancel.is_set():return
        p=profile/rel
        if not any(within(p,v['drive']) for v in volumes) or protected(p) or any(within(p,x) for x in exclusions):continue
        try:
            if not path_chain_safe(p):continue
            st=p.lstat()
            if not is_regular(st):continue
            yield {'label':'Docker virtual disk (do not delete)','path':str(p),'bytes':st.st_size,'files':1,'status':'metadata only','errors':0,'skipped':0}
        except OSError:continue
