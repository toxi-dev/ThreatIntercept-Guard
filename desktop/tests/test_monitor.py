import hashlib,json,os,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
from guard import core,intel,monitor
class TestEngine(core.Engine):
    name='Synthetic test provider';version='QA fixture only'
    def scan(self,f,cancel,size):
        f.seek(0);data=f.read()
        return core.EngineResult('detected','Synthetic.Confirmed') if data.startswith(b'QA confirmed benign') else core.EngineResult('no_match')
class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.dir=self.root/'Downloads';self.dir.mkdir(mode=0o700);self.state=self.root/'state';self.events=[];self.notifications=[]
        self.patches=[patch.object(Path,'home',return_value=self.root),patch.object(core,'STATE',self.state),patch.object(core,'elevated',return_value=False)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.temp.cleanup()
    def make(self,name='benign.dat',data=b'QA confirmed benign fixture'):
        p=self.dir/name;p.write_bytes(data);return p
    def mon(self,confirmed='notify',review=False,native=False):
        return monitor.FolderMonitor(monitor.Policy((self.dir,),confirmed,review,native),lambda k,d:self.events.append((k,d)),engine_factory=TestEngine,notifier=lambda severity:self.notifications.append(severity) or True)
    def scan_two(self,m):m.cycle(TestEngine());m.cycle(TestEngine())
    def test_feed_update_rechecks_unchanged_file(self):
        p=self.make(data=b'clean QA fixture');m=self.mon();self.scan_two(m);self.assertEqual(m.scanned,1)
        self.assertEqual(self.events[-1][1]['pending'],0)
        intel.replace_source('QA','synthetic',(hashlib.sha256(p.read_bytes()).hexdigest()+'\n').encode())
        m.cycle(TestEngine());self.assertEqual(m.scanned,2);self.assertEqual(m.alerts,1);self.assertTrue(p.exists())
        self.assertEqual(monitor.read_alerts()[-1]['status'],'review')
    def test_initial_pending_and_engine_warning(self):
        self.make(data=b'clean QA fixture');m=self.mon();m.cycle(core.Engine())
        self.assertEqual(self.events[-1][1]['pending'],1)
        self.assertIn('engine unavailable',self.events[-1][1]['warning'])
        m.cycle(core.Engine());self.assertEqual(self.events[-1][1]['pending'],0)
        self.assertIn('engine unavailable',self.events[-1][1]['warning'])
    def test_existing_new_and_changed_stable(self):
        m=self.mon();p=self.make(data=b'clean');m.cycle(TestEngine());self.assertEqual(m.scanned,0)
        m.cycle(TestEngine());self.assertEqual(m.scanned,1);m.cycle(TestEngine());self.assertEqual(m.scanned,1)
        p.write_bytes(b'QA confirmed benign changed');m.cycle(TestEngine());self.assertEqual(m.scanned,1);m.cycle(TestEngine());self.assertEqual(m.scanned,2);self.assertEqual(m.alerts,1);self.assertTrue(p.exists())
        self.assertEqual(len(monitor.read_alerts()),1);self.assertEqual(monitor.read_alerts()[0]['status'],'detected')
    def test_actual_background_loop_new_change(self):
        events=[];alert=threading.Event();cancel=threading.Event()
        def emit(k,d):
            events.append(k)
            if k=='alert':alert.set()
        with patch.object(monitor,'MIN_INTERVAL',0.05):
            m=monitor.FolderMonitor(monitor.Policy((self.dir,),native_notifications=False,interval=.05),emit,cancel,engine_factory=TestEngine)
        worker=threading.Thread(target=m.run,daemon=True);worker.start()
        try:
            time.sleep(.08);p=self.make();self.assertTrue(alert.wait(3));self.assertTrue(p.exists());self.assertIn('running',events)
        finally:cancel.set();worker.join(3)
        self.assertFalse(worker.is_alive());self.assertIn('stopped',events)
    def test_native_alert_mock(self):
        m=self.mon(native=True);self.make();self.scan_two(m)
        for _ in range(25):
            if self.notifications:break
            time.sleep(.01)
        self.assertEqual(self.notifications,['detected']);self.assertTrue(any(k=='alert' for k,d in self.events));self.assertTrue(any(k=='notification' for k,d in self.events))
    def test_confirmed_auto_quarantine_then_restore(self):
        m=self.mon('quarantine');p=self.make();self.scan_two(m)
        if os.name=='nt' and p.exists():self.skipTest('Host ACL safety refused automatic mutation')
        self.assertFalse(p.exists());item=core.quarantine_items()[0];self.assertTrue(item['confirmed']);self.assertEqual(item['status'],'quarantined');core.restore(item['id']);self.assertTrue(p.exists())
    def test_confirmed_auto_purge_only_quarantine_payload(self):
        m=self.mon('purge');p=self.make();other=self.make('keep.txt',b'clean');self.scan_two(m)
        if os.name=='nt' and p.exists():self.skipTest('Host ACL safety refused automatic mutation')
        self.assertFalse(p.exists());self.assertTrue(other.exists());r=core.quarantine_items()[0];self.assertEqual(r['status'],'purged');self.assertFalse((core.quarantine_root()/r['id']/'payload.quarantine').exists())
        with self.assertRaises(ValueError):core.restore(r['id'])
    def test_review_isolated_pending_not_purged(self):
        p=self.make(data=b'QA harmless reviewed metadata');intel.replace_source('QA benign','synthetic',(hashlib.sha256(p.read_bytes()).hexdigest()+'\n').encode());m=self.mon('purge',True);self.scan_two(m)
        if os.name=='nt' and p.exists():self.skipTest('Host ACL safety refused automatic mutation')
        self.assertFalse(p.exists());r=core.quarantine_items()[0];self.assertFalse(r['confirmed']);self.assertEqual(r['assessment'],'review');self.assertEqual(r['status'],'quarantined')
        with self.assertRaises(ValueError):core.purge(r['id'])
        core.restore(r['id']);self.assertTrue(p.exists())
    def test_eicar_not_auto_remediated(self):
        p=self.make(data=b'x'*68);sha=hashlib.sha256(p.read_bytes()).hexdigest()
        m=self.mon('purge',True)
        with patch.object(core,'EICAR_SHA',sha),patch.object(core,'SIGNATURES',{sha:'EICAR standard antivirus test (harmless)'}):self.scan_two(m)
        self.assertTrue(p.exists());self.assertEqual(m.alerts,1);self.assertEqual(core.quarantine_items(),[])
    def test_review_privacy_only_refused(self):
        p=self.make();item=core.inspect_file(p,TestEngine(),threading.Event());item.status='review';item.confirmed=False;item.signature='';item.evidence=['Privacy review: name suggests sensitive material'];m=self.mon('purge',True)
        action,result=monitor.remediate(item,m.policy);self.assertIsNone(result);self.assertTrue(p.exists())
    def test_raced_and_linked_file_refused(self):
        p=self.make();item=core.inspect_file(p,TestEngine(),threading.Event());p.write_bytes(b'changed after scan')
        with self.assertRaises((OSError,ValueError)):core.quarantine(item,approved_roots=(self.dir,))
        p.write_bytes(b'QA confirmed benign again');item=core.inspect_file(p,TestEngine(),threading.Event());link=self.dir/'linked.dat';os.link(p,link)
        with self.assertRaises((OSError,ValueError)):core.quarantine(item,approved_roots=(self.dir,))
        self.assertTrue(p.exists());self.assertTrue(link.exists())
    def test_shared_or_sensitive_refused(self):
        p=self.make('creds.pem');item=core.inspect_file(p,TestEngine(),threading.Event())
        with self.assertRaises((OSError,ValueError)):core.quarantine(item,approved_roots=(self.dir,))
        if os.name!='nt':
            p=self.make('shared.dat');p.chmod(0o666);item=core.inspect_file(p,TestEngine(),threading.Event())
            with self.assertRaises((OSError,ValueError)):core.quarantine(item,approved_roots=(self.dir,))
    def test_root_scope_and_cancel(self):
        with self.assertRaises(ValueError):monitor.validate_policy(monitor.Policy((self.root,)))
        m=self.mon();self.make();m.cancel.set();m.run();self.assertEqual(m.scanned,0);self.assertTrue(any(k=='stopped' for k,d in self.events))
    def test_collision_remains_refused(self):
        p=self.make();item=core.inspect_file(p,TestEngine(),threading.Event());q=core.quarantine(item);p.write_text('existing unrelated file')
        with self.assertRaises(FileExistsError):core.restore(q['id'])
        self.assertEqual(p.read_text(),'existing unrelated file')
    def test_purge_changed_payload_refused(self):
        p=self.make();item=core.inspect_file(p,TestEngine(),threading.Event());q=core.quarantine(item);stored=core.quarantine_root()/q['id']/'payload.quarantine';stored.write_bytes(b'changed')
        with self.assertRaises((OSError,ValueError)):core.purge(q['id'])
        self.assertTrue(stored.exists())
    def test_cap_reports_coverage_warning(self):
        for i in range(6):self.make(str(i),b'harmless')
        m=self.mon()
        with patch.object(monitor,'MAX_TRACKED',3):m.cycle(TestEngine())
        self.assertIn('cap reached',m.issue);self.assertLessEqual(len(m.observed),3)
    def test_moved_root_symlink_refused(self):
        if os.name=='nt':self.skipTest('symlink creation may be limited')
        m=self.mon();other=self.root/'other';other.mkdir();self.dir.rmdir();self.dir.symlink_to(other,target_is_directory=True);(other/'file').write_bytes(b'QA confirmed benign')
        self.scan_two(m);self.assertEqual(m.scanned,0);self.assertTrue((other/'file').exists())
    def device(self,roots=None,mounts=None,confirmed='notify',scope_factory=None):
        roots=tuple(roots or [self.root])
        return monitor.DeviceMonitor(monitor.Policy((),confirmed,native_notifications=False,scope="device"),lambda k,d:self.events.append((k,d)),engine_factory=TestEngine,scope_factory=scope_factory or (lambda:monitor.DeviceScope(roots,frozenset(mounts or roots))))
    def run_sweep(self,m):
        n=m.sweeps
        for _ in range(100):
            m.cycle(TestEngine())
            if m.sweeps>n:return
        self.fail("Whole-device sweep did not complete")
    def test_device_default_scope_and_cli(self):
        from guard import __main__ as cli
        self.assertEqual(monitor.validate_policy(monitor.Policy((),scope="device")).roots,())
        with self.assertRaises(ValueError):monitor.validate_policy(monitor.Policy((self.dir,),scope="device"))
        with patch.object(monitor,'DeviceMonitor') as worker:
            self.assertEqual(cli.main(["monitor","--confirm"]),0)
            self.assertEqual(worker.call_args.args[0].scope,"device")
            self.assertEqual(worker.call_args.args[0].roots,())
            worker.return_value.run.assert_called_once()
        with patch.object(monitor,'FolderMonitor') as worker:
            self.assertEqual(cli.main(["monitor",str(self.dir),"--confirm"]),0)
            self.assertEqual(worker.call_args.args[0].scope,"folders")
            worker.return_value.run.assert_called_once()
    def test_device_scans_outside_personal_and_revisits_changes(self):
        other=self.root/'Outside';other.mkdir();p=other/'fixture.dat';p.write_bytes(b'clean')
        m=self.device()
        try:
            self.run_sweep(m);self.assertEqual(m.scanned,1)
            self.run_sweep(m);self.assertEqual(m.scanned,1)
            p.write_bytes(b'QA confirmed benign changed outside user folders')
            self.run_sweep(m);self.assertEqual(m.scanned,2);self.assertEqual(m.alerts,1);self.assertTrue(p.exists())
            self.assertEqual(self.events[-1][1]['scope'],'device')
            self.assertIn('Polling',self.events[-1][1]['warning'])
        finally:m.cleanup()
    def test_device_sweep_resumes_past_cache_and_entry_cap(self):
        other=self.root/'Outside';other.mkdir()
        for i in range(15):(other/str(i)).write_bytes(b'QA confirmed benign fixture')
        m=self.device()
        try:
            with patch.object(monitor,'DEVICE_CACHE',3),patch.object(monitor,'DEVICE_ENTRY_BUDGET',4),patch.object(monitor,'DEVICE_CHECK_BUDGET',2):
                self.run_sweep(m)
            self.assertEqual(len([d for k,d in self.events if k=='alert']),15)
            self.assertLessEqual(len(m.cache),3);self.assertGreater(m.evictions,0)
            self.assertTrue(all((other/str(i)).exists() for i in range(15)))
            self.assertGreater(m.visited,15)
        finally:m.cleanup()
    def test_device_mount_scope_ignores_nested_network_and_private_state(self):
        other=self.root/'OtherVolume';other.mkdir();(other/'readable').write_bytes(b'QA confirmed benign fixture')
        forbidden=self.root/'Remote';forbidden.mkdir();(forbidden/'never').write_bytes(b'QA confirmed benign fixture')
        self.state.mkdir(mode=0o700);(self.state/'never').write_bytes(b'QA confirmed benign fixture')
        m=self.device([self.root,other],[self.root,other,forbidden])
        try:
            self.run_sweep(m)
            self.assertEqual(m.scanned,1)
            self.assertEqual([d['path'] for k,d in self.events if k=='alert'],[str(other/'readable')])
            self.assertGreater(m.skipped,0)
        finally:m.cleanup()
    def test_device_refresh_scope_and_feed(self):
        p=self.make(data=b'clean QA fixture');other=self.root/'ExtraVolume';other.mkdir();new=other/'extra';new.write_bytes(b'QA confirmed benign extra')
        active=[self.root];scope=lambda:monitor.DeviceScope(tuple(active),frozenset([self.root,other]))
        m=self.device(scope_factory=scope)
        try:
            self.run_sweep(m);self.assertEqual(m.scanned,1)
            active.append(other)
            intel.replace_source('QA','synthetic',(hashlib.sha256(p.read_bytes()).hexdigest()+'\n').encode())
            self.run_sweep(m)
            self.assertGreaterEqual(m.scanned,3)
            self.assertTrue(any(k=='alert' and d['path']==str(new) for k,d in self.events))
            self.assertTrue(any(k=='alert' and d['path']==str(p) and d['status']=='review' for k,d in self.events))
        finally:m.cleanup()
    def test_device_remediation_does_not_move_outside_safe_personal_paths(self):
        p=self.root/'outside.dat';p.write_bytes(b'QA confirmed benign outside')
        m=self.device(confirmed='purge')
        try:
            self.run_sweep(m);self.assertTrue(p.exists());self.assertEqual(m.alerts,1);self.assertEqual(core.quarantine_items(),[])
        finally:m.cleanup()
    def test_linux_mount_parser(self):
        if os.name=='nt':self.skipTest('Linux mount paths')
        source=r'''1 0 8:1 / / rw - ext4 /dev/sda1 rw
2 1 0:44 / /proc rw - proc proc rw
3 1 8:2 / /media/USB\040Disk rw - vfat /dev/sdb1 rw
4 1 0:71 / /mnt/shared rw - cifs //host/share rw
5 1 8:1 / /mnt/alias rw - ext4 /dev/sda1 rw
6 1 0:22 / /tmp rw - tmpfs tmpfs rw
7 1 0:19 / /run rw - tmpfs tmpfs rw
8 7 8:3 / /run/media/user/Work rw - exfat /dev/sdc1 rw
9 1 8:4 / /sys/odd rw - ext4 /dev/sdd1 rw
'''
        scope=monitor.linux_scope(source.splitlines())
        self.assertEqual(set(scope.roots),{Path('/'),Path('/media/USB Disk'),Path('/tmp'),Path('/run/media/user/Work')})
        self.assertTrue(Path('/mnt/shared') in scope.mounts)
        self.assertTrue(Path('/mnt/alias') in scope.mounts)
    def test_device_background_loop_cancellation(self):
        events=[];alert=threading.Event();cancel=threading.Event()
        target=self.root/'Outside';target.mkdir()
        def emit(k,d):
            events.append(k)
            if k=='alert':alert.set()
        with patch.object(monitor,'MIN_INTERVAL',0.05):
            m=monitor.DeviceMonitor(monitor.Policy((),native_notifications=False,interval=.05,scope='device'),emit,cancel,engine_factory=TestEngine,scope_factory=lambda:monitor.DeviceScope((self.root,),frozenset([self.root])))
        worker=threading.Thread(target=m.run,daemon=True);worker.start()
        try:
            time.sleep(.08);p=target/'new.dat';p.write_bytes(b'QA confirmed benign fixture');self.assertTrue(alert.wait(3));self.assertTrue(p.exists())
        finally:cancel.set();worker.join(3)
        self.assertFalse(worker.is_alive());self.assertIn('stopped',events)
        self.assertIsNone(m.sweep)
if __name__=='__main__':unittest.main()
