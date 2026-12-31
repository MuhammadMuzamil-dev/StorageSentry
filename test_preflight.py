"""Independent release repair and stronger exact-selection fixture tests."""
import unittest, tempfile, hashlib, zipfile, os, time
from pathlib import Path
from bootstrap import verify_and_repair
from core import Rule

class RepairTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='StorageSentryRepairTest-')
        self.root=Path(self.tmp.name)
        self.bundle=self.root/'release.zip'
        with zipfile.ZipFile(self.bundle,'w') as z:z.writestr('app.py',b'trusted')
        self.digest=hashlib.sha256(self.bundle.read_bytes()).hexdigest()
    def tearDown(self):self.tmp.cleanup()
    def repair(self,digest=None):return verify_and_repair(self.root,self.bundle,digest or self.digest,('app.py',))
    def test_missing_and_corrupt_app_repair(self):
        f=self.root/'app.py'
        self.assertEqual(self.repair(),['app.py']);self.assertEqual(f.read_bytes(),b'trusted')
        f.write_bytes(b'broken');sentinel=self.root/'personal.txt';sentinel.write_bytes(b'KEEP')
        self.assertEqual(self.repair(),['app.py']);self.assertEqual(f.read_bytes(),b'trusted')
        self.assertEqual(sentinel.read_bytes(),b'KEEP')
        self.assertTrue(any(p.read_bytes()==b'broken' for p in (self.root/'repair_backups').glob('*/app.py')))
        self.assertEqual(self.repair(),[])
    def test_bad_bundle_blocks(self):
        f=self.root/'app.py';f.write_bytes(b'original')
        with self.assertRaises(RuntimeError):self.repair('0'*64)
        self.assertEqual(f.read_bytes(),b'original')
    def test_hardlink_blocks(self):
        private=self.root/'private.txt';private.write_bytes(b'KEEP')
        try:os.link(private,self.root/'app.py')
        except OSError:self.skipTest('Hard links unavailable')
        with self.assertRaises(RuntimeError):self.repair()
        self.assertEqual(private.read_bytes(),b'KEEP')
    def test_unknown_archive_member_blocks(self):
        with zipfile.ZipFile(self.bundle,'a') as z:z.writestr('../escape',b'bad')
        digest=hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        with self.assertRaises(RuntimeError):self.repair(digest)
        self.assertFalse((self.root/'app.py').exists())

