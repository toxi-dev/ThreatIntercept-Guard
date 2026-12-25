"""Only synthetic local archive/file fixtures; no real malware, system changes or Internet."""
import hashlib,io,os,tempfile,threading,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
from guard import core,managed_engine as m

class ManagedEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.p=patch.object(core,"STATE",self.root/"state");self.p.start()
        self.c=threading.Event()
    def tearDown(self):
        self.p.stop();self.temp.cleanup()
    def zip_fixture(self):
        file=self.root/"fixture.zip";data=b"Harmless vendor fixture"
        with zipfile.ZipFile(file,"w") as z:
            z.writestr("vendor/engine.exe",data)
            z.writestr("vendor/../unselected.txt",b"never extract")
        pkg={"name":"fixture.zip","size":file.stat().st_size,"sha256":hashlib.sha256(file.read_bytes()).hexdigest(),
             "files":{"engine.exe":{"source":"vendor/engine.exe","size":len(data),"sha256":hashlib.sha256(data).hexdigest()}}}
        return file,pkg
    def test_selected_archive_and_tamper(self):
        f,p=self.zip_fixture();dest=self.root/"extracted";m.unpack(f,dest,p,self.c)
        self.assertEqual(list(dest.iterdir()),[dest/"engine.exe"])
        (dest/"engine.exe").write_bytes(b"tamper")
        with self.assertRaises(ValueError):m.verify_tree(dest,p)
    def test_extra_library_refused(self):
        f,p=self.zip_fixture();dest=self.root/"extracted";m.unpack(f,dest,p,self.c)
        (dest/"extra.dll").write_bytes(b"extra")
        with self.assertRaises(ValueError):m.verify_tree(dest,p)
    def test_download_pin_and_cancel(self):
        f,p=self.zip_fixture();out=self.root/"actual.zip"
        m.download(p,out,self.c,lambda _:None,opener=lambda *a:io.BytesIO(f.read_bytes()))
        self.assertEqual(out.read_bytes(),f.read_bytes())
        with self.assertRaises(ValueError):m.download(p,self.root/"wrong",self.c,lambda _:None,opener=lambda *a:io.BytesIO(b"wrong"))
        self.c.set()
        with self.assertRaises(core.Cancelled):m.download(p,self.root/"cancel",self.c,lambda _:None,opener=lambda *a:io.BytesIO(f.read_bytes()))
    def test_definitions_not_ready_or_unapproved_custom_rules(self):
        self.assertFalse(m.defs_available())
        d=m.database_dir();d.mkdir(parents=True)
        for n in ("main.cvd","daily.cld","main-63.cvd.sign","daily-28221.cvd.sign","bytecode-339.cvd.sign","freshclam.dat"):(d/n).write_bytes(b"synthetic existence fixture")
        self.assertTrue(m.defs_available())
        (d/"untrusted.ndb").write_bytes(b"untrusted")
        self.assertFalse(m.defs_available())
    def test_no_elevated_install(self):
        with patch.object(core,"elevated",return_value=True),self.assertRaises(ValueError):m.setup(self.c)
        self.assertFalse(m.root().exists())
    def test_engine_status_never_becomes_review_by_wording_only(self):
        p=self.root/"ordinary.txt";p.write_text("Harmless file")
        r=core.inspect_file(p,core.Engine(),self.c)
        self.assertEqual(r.status,"hash_only")
        self.assertFalse(r.confirmed)
    def test_managed_engine_selection_and_external_fallback(self):
        fake=object()
        with patch.object(m,"engine",return_value=fake),patch.object(core,"DaemonEngine",side_effect=OSError):
            self.assertIs(core.choose_engine(),fake)
        with patch.object(m,"engine",return_value=None),patch.object(core,"DaemonEngine",side_effect=OSError),patch.object(core,"engine_binary",return_value=None):
            self.assertFalse(core.choose_engine().version)
