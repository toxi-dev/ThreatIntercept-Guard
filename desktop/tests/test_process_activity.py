"""Safe fixtures and a native harmless process identity test."""
from contextlib import nullcontext
import hashlib, os, sys, tempfile, threading, time, unittest, subprocess
from pathlib import Path
from unittest.mock import patch
from guard import core, process_activity as pa

class FixtureEngine(core.Engine):
    name='Benign synthetic test engine'
    version='test'
    def __init__(self,status='no_match'):self.status=status
    def scan(self,f,cancel,size):
        f.seek(0)
        return core.EngineResult(self.status,'Synthetic.Confirmed.Demo' if self.status=='detected' else '')

def fixture_proc(pid=1,start='100',image=None,cpu=5.,rss=1000,ident=None,parent=0):
    return pa.Process(pid,parent,'fixture',start,image,cpu,rss,ident)

def stat_line(pid=123,start=987,name='abc ) strange name',cpu=350,rss=10):
    fields=['S','1']+['0']*20
    fields[11]=str(cpu-5);fields[12]='5';fields[19]=str(start);fields[21]=str(rss)
    return f'{pid} ({name}) '+' '.join(fields)

class ProcessActivityTests(unittest.TestCase):
    def test_linux_stat_with_parenthesis_in_name(self):
        row=pa.parse_linux_stat(stat_line(),clock_ticks=100,pagesize=4096)
        self.assertEqual(row.key,(123,'987'))
        self.assertEqual(row.name,'abc ) strange name')
        self.assertEqual(row.cpu_seconds,3.5)
        self.assertEqual(row.rss,40960)
        with self.assertRaises(ValueError):pa.parse_linux_stat('123 (bad) S',100,4096)
    def test_windows_strict_projected_rows(self):
        sample={'pid':7,'parent':2,'name':'fixture.exe','image':r'C:\Program Files\fixture.exe','start':'123','cpu':1.5,'rss':1048576}
        s=pa.parse_windows_rows([sample,{'pid':8,'name':'other.exe'}],1)
        self.assertTrue(s.truncated);self.assertEqual(len(s.rows),1)
        self.assertEqual(s.rows[0].key,(7,'123'));self.assertEqual(s.rows[0].cpu_seconds,1.5)
        s=pa.parse_windows_rows([dict(sample,start=123,cpu=False,rss=-100,command_line='never stored')],2)
        self.assertIsNone(s.rows[0].key);self.assertIsNone(s.rows[0].cpu_seconds);self.assertIsNone(s.rows[0].rss)
        self.assertNotIn('command_line',vars(s.rows[0]))
        with self.assertRaises(ValueError):pa.parse_windows_rows([sample]*3,1)
    def test_bounds_and_pid_reuse(self):
        with self.assertRaises(ValueError):pa.snapshot(0)
        with self.assertRaises(ValueError):pa.snapshot(pa.MAX_PROCESSES+1)
        old=pa.Snapshot(1,(fixture_proc(pid=4,start='1',cpu=2,rss=100,parent=2,image='/usr/bin/fixture'),),False)
        new=pa.Snapshot(3,(fixture_proc(pid=4,start='2',cpu=5,rss=200,parent=3,image='/tmp/fixture'),),False)
        observed=pa.observations(new,old)[4]
        self.assertIsNone(observed['cpu_percent']);self.assertIsNone(observed['rss_delta'])
        self.assertTrue(any('PID identity differs' in x for x in observed['events']))
        self.assertTrue(any('temporary path' in x for x in observed['events']))
        new=pa.Snapshot(3,(fixture_proc(pid=4,start='1',cpu=5,rss=200,parent=3,image='/tmp/fixture'),),False)
        measured=pa.observations(new,old)[4]
        self.assertEqual(measured['cpu_percent'],150.)
        self.assertEqual(measured['rss_delta'],100)
        self.assertTrue(any('Executable path or identity changed' in x for x in measured['events']))
        self.assertTrue(any('Parent PID changed' in x for x in measured['events']))
    @unittest.skipIf(os.name=='nt','Linux fixture procfs only')
    def test_linux_snapshot_bounded_and_executable_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);binary=root/'fixture.bin';binary.write_bytes(b'harmless bytes')
            for n in (1,2,3):
                base=root/str(n);base.mkdir();(base/'stat').write_text(stat_line(n,n+100))
                (base/'exe').symlink_to(binary)
            s=pa._linux_snapshot(2,root);self.assertTrue(s.truncated);self.assertEqual(len(s.rows),2)
            stat=binary.stat()
            self.assertTrue(all(x.image_identity==(stat.st_dev,stat.st_ino) for x in s.rows))
    def test_local_mount_resolution(self):
        lines=[
            '1 0 8:1 / / rw - ext4 /dev/fixture rw',
            '2 1 0:30 / /mnt/share rw - nfs remote:/share rw',
            '3 1 8:2 / /mnt/local\\040space rw - ext4 /dev/fixture rw',
            '4 1 0:40 / /tmp rw - tmpfs tmpfs rw',
        ]
        # Pure path parser works on Linux only; Windows path semantics differ.
        if os.name=='nt':self.skipTest('Linux mount paths')
        self.assertTrue(pa.linux_local_image(Path('/usr/bin/fixture'),lines))
        self.assertFalse(pa.linux_local_image(Path('/mnt/share/test'),lines))
        self.assertTrue(pa.linux_local_image(Path('/mnt/local space/test'),lines))
        self.assertTrue(pa.linux_local_image(Path('/tmp/test'),lines))
    def test_inspection_local_hash_and_review(self):
        # Temporary file on local QA filesystem. No executable content; no engine/network.
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fixture.bin';p.write_bytes(b'harmless process-file test fixture')
            row=fixture_proc(image=str(p))
            digest=hashlib.sha256(p.read_bytes()).hexdigest()
            lookup=lambda:nullcontext(None)
            r=pa.inspect_image(row,FixtureEngine(),threading.Event(),reader=lambda _:row,intel_lookup=lookup,local_match=lambda *_:[])
            self.assertEqual(r.digest,digest)
            self.assertEqual(r.status,'No engine match (not proof of safety)')
            self.assertEqual(p.read_bytes(),b'harmless process-file test fixture')
            r=pa.inspect_image(row,core.Engine(),threading.Event(),reader=lambda _:row,intel_lookup=lookup,local_match=lambda *_:[('Demo','Reported','2026-12-25','Test source')])
            self.assertEqual(r.status,'Reported hash match (review)')
            self.assertTrue(any('Reported SHA-256 match' in e for e in r.evidence))
            self.assertTrue(p.exists())
            r=pa.inspect_image(row,FixtureEngine('detected'),threading.Event(),reader=lambda _:row,intel_lookup=lookup,local_match=lambda *_:[])
            self.assertEqual(r.status,'Engine detection (file only)')
            self.assertTrue(p.exists()) # never moves a file even on verified engine detection
    def test_inspection_races_and_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fixture.bin';p.write_bytes(b'hello')
            row=fixture_proc(pid=42,image=str(p));other=fixture_proc(pid=42,start='2',image=str(p))
            r=pa.inspect_image(row,FixtureEngine(),threading.Event(),reader=lambda _:other)
            self.assertFalse(r.digest);self.assertEqual(r.status,'Unavailable')
            rows=iter((row,other))
            r=pa.inspect_image(row,FixtureEngine(),threading.Event(),reader=lambda _:next(rows),intel_lookup=lambda:nullcontext(None))
            self.assertFalse(r.digest);self.assertEqual(r.status,'Unavailable')
            with patch.object(pa,'MAX_EXECUTABLE',4):
                r=pa.inspect_image(row,FixtureEngine(),threading.Event(),reader=lambda _:row)
                self.assertFalse(r.digest);self.assertIn('limit',r.evidence[0])
            class RaceEngine(FixtureEngine):
                def scan(self,f,cancel,size):
                    p.write_bytes(b'changed content')
                    return core.EngineResult('detected','Synthetic fixture')
            try:r=pa.inspect_image(row,RaceEngine(),threading.Event(),reader=lambda _:row)
            except PermissionError:
                self.skipTest('Filesystem prevented simultaneous fixture write')
            self.assertFalse(r.digest);self.assertEqual(r.status,'Unavailable')
    def test_native_harmless_child_identity(self):
        # Real OS query, only our disposable sample process, no other user
        # process inspected. No file/memory/network data collected.
        p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)'],
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            row=pa.read_process(p.pid)
            self.assertEqual(row.pid,p.pid);self.assertIsNotNone(row.key)
            self.assertEqual(row.parent,os.getpid())
            self.assertIsNotNone(row.image)
            self.assertTrue(pa.same_image(row,pa.read_process(p.pid)))
            self.assertIsNotNone(row.rss)
        finally:
            p.terminate();p.wait(timeout=10)

if __name__=='__main__':unittest.main()
