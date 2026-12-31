"""Explicit QA command: uses isolated temporary fixtures; unlocks cleanup only on Windows."""
import os, sys, json, datetime, unittest
from pathlib import Path
from app import fingerprint, ROOT
from core import path_chain_safe
from bootstrap import atomic_write, safe_file
if __name__=='__main__':
    if os.name!='nt':
        print('Windows-native QA cannot be certified on this OS. No marker written.')
        sys.exit(1)
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        print('Run as normal user, not Administrator. No marker written.')
        sys.exit(1)
    suite=unittest.defaultTestLoader.loadTestsFromNames(['test_core','test_deep','test_preflight'])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    native_skipped=any('WindowsNative' in str(test) for test,_ in result.skipped)
    if not result.wasSuccessful() or native_skipped:
        print('QA failed or native checks skipped. Cleanup stays locked. Audit still works.')
        # Invalidate any old stamp without deleting arbitrary files.
        marker=ROOT/'windows_qa_pass.json'
        if marker.exists():
            try:atomic_write(marker,b'{}')
            except (OSError,RuntimeError):pass
        sys.exit(1)
    marker=ROOT/'windows_qa_pass.json'
    if not path_chain_safe(ROOT) or (marker.exists() and not path_chain_safe(marker)) or marker.is_symlink():
        print('QA marker path blocked. Cleanup stays locked.');sys.exit(1)
    atomic_write(marker,json.dumps({'fingerprint':fingerprint(),'time':datetime.datetime.now().astimezone().isoformat(),
                                  'tests':result.testsRun,'skipped':len(result.skipped)}).encode('utf-8'))
    print('PASS: native Windows QA completed. Starting verified release.')
