"""Developer-only reproducible offline payload build; no scanning or cleanup."""
from pathlib import Path
import zipfile, io, hashlib, re, sys
import bootstrap
root=Path(__file__).resolve().parent

def payload_bytes():
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name in bootstrap.OWNED:
            p=root/name
            if not bootstrap.safe_file(p):raise RuntimeError('Missing release member: '+name)
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
            z.writestr(info,p.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    return b.getvalue()

def main():
    bootstrap.safe_dir(root)
    payload=payload_bytes();digest=hashlib.sha256(payload).hexdigest()
    if '--check' in sys.argv:
        if (root/'release_payload.zip').read_bytes()!=payload or digest!=bootstrap.EXPECTED_SHA256:
            raise SystemExit('Release payload/checksum out of date. Run build_release.py.')
    else:
        s=(root/'bootstrap.py').read_text(encoding='utf-8')
        new,n=re.subn(r"(?m)^EXPECTED_SHA256 = '[0-9a-f]{64}'$",f"EXPECTED_SHA256 = '{digest}'",s)
        if n!=1:raise RuntimeError('Unexpected bootstrap digest declaration')
        bootstrap.atomic_write(root/'release_payload.zip',payload)
        bootstrap.atomic_write(root/'bootstrap.py',new.encode('utf-8'))
    print('Release payload SHA-256:',digest)
if __name__=='__main__':main()
