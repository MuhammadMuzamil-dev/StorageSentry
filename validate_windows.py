"""Explicit QA command: uses isolated temporary fixtures; unlocks cleanup only on Windows."""
import os, sys, json, datetime, unittest
from pathlib import Path
from app import fingerprint, ROOT
from core import path_chain_safe
if __name__=='__main__':
    if os.name!='nt':
        print('Windows-native QA cannot be certified on this OS. No marker written.')
        sys.exit(1)
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        print('Run as normal user, not Administrator. No marker written.')
        sys.exit(1)
    suite=unittest.defaultTestLoader.loadTestsFromNames(['test_core','test_deep'])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    native_skipped=any('WindowsNative' in str(test) for test,_ in result.skipped)
    if not result.wasSuccessful() or native_skipped:
        print('QA failed or native checks skipped. Cleanup stays locked. Audit still works.')
        # Invalidate any old stamp without deleting arbitrary files.
        marker=ROOT/'windows_qa_pass.json'
        if marker.exists() and path_chain_safe(marker): marker.write_text('{}',encoding='utf-8')
        sys.exit(1)
    marker=ROOT/'windows_qa_pass.json'
    if not path_chain_safe(ROOT) or (marker.exists() and not path_chain_safe(marker)) or marker.is_symlink():
        print('QA marker path blocked. Cleanup stays locked.');sys.exit(1)
    marker.write_text(json.dumps({'fingerprint':fingerprint(),'time':datetime.datetime.now().astimezone().isoformat(),
                                  'tests':result.testsRun,'skipped':len(result.skipped)}),encoding='utf-8')
    print('PASS: native Windows QA completed. Restart START.cmd to unlock cleanup.')
