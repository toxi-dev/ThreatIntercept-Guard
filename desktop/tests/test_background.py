"""Only temporary-home local fixture workers. No device sweep or native toast."""
import hashlib, json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
from guard import background, core, intel, monitor

class BackgroundTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="guard-background-qa-")
        self.home=Path(self.temp.name);self.folder=self.home/"Downloads";self.folder.mkdir()
        self.env=patch.dict(os.environ,{"HOME":str(self.home),"USERPROFILE":str(self.home)})
        self.state=patch.object(core,"STATE",self.home/".threatintercept-guard")
        self.env.start();self.state.start()
        self.base=background.directory(True)
        self.policy=monitor.Policy((self.folder,),native_notifications=False)
    def tearDown(self):
        try:
            if background.snapshot()["active"]:
                try:background.request_stop()
                except Exception:pass
                self.wait(lambda s:not s["active"],timeout=20)
        finally:
            self.state.stop();self.env.stop();self.temp.cleanup()
    def wait(self,predicate,timeout=35):
        end=time.monotonic()+timeout
        last={}
        while time.monotonic()<end:
            last=background.snapshot()
            if predicate(last):return last
            time.sleep(.15)
        self.fail("Worker condition not reached: "+repr(last))
    def test_detached_worker_detects_after_launch_process_exits_and_reopens(self):
        payload=b"Harmless background worker review fixture, not executable."
        intel.replace_source("QA","synthetic",(hashlib.sha256(payload).hexdigest()+"\n").encode())
        # Actual CLI process starts background worker and exits, then a different
        # process can inspect it. Full-device mode never runs in these fixtures.
        cmd=[sys.executable,"-m","guard","monitor-background",str(self.folder),"--no-native-notifications","--confirm"]
        first=subprocess.run(cmd,capture_output=True,text=True,timeout=15,check=True)
        self.assertIn("Background protection requested",first.stdout)
        running=self.wait(lambda s:s.get("phase")=="running")
        self.assertTrue(running["active"]);self.assertNotEqual(running["pid"],os.getpid())
        session=running["session"]
        duplicate=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
        self.assertNotEqual(duplicate.returncode,0)
        self.assertEqual(background.snapshot()["session"],session)
        with self.assertRaises(background.Busy):
            with background.maintenance():pass
        p=self.folder/"after-launcher-exit.txt";p.write_bytes(payload)
        alert=self.wait(lambda s:s.get("alerts",0)>=1)
        self.assertEqual(alert["session"],session)
        self.assertTrue(p.exists());self.assertEqual(p.read_bytes(),payload)
        records=monitor.read_alerts()
        self.assertTrue(any(x.get("status")=="review" and x.get("path")==str(p) for x in records),records)
        status=subprocess.run([sys.executable,"-m","guard","monitor-status"],capture_output=True,text=True,timeout=10,check=True)
        self.assertEqual(json.loads(status.stdout)["session"],session)
        subprocess.run([sys.executable,"-m","guard","monitor-stop","--confirm"],capture_output=True,text=True,timeout=10,check=True)
        stopped=self.wait(lambda s:not s["active"])
        self.assertEqual(stopped["phase"],"stopped",stopped)
        with background.maintenance():pass
        self.assertTrue(monitor.read_alerts())
    def test_stale_running_record_does_not_claim_protection(self):
        with background.lock(self.base/"gate.lock") as acquired:
            self.assertTrue(acquired);session,row=background._reserve(self.base,self.policy,False)
        background._write(self.base/"status.json",{**row,"phase":"running","pid":999999})
        status=background.snapshot()
        self.assertFalse(status["active"]);self.assertEqual(status["phase"],"failed")
        self.assertFalse(background.request_stop())
    def test_stale_start_request_cannot_launch(self):
        with background.lock(self.base/"gate.lock") as acquired:
            self.assertTrue(acquired);session,row=background._reserve(self.base,self.policy,False)
        background._write(self.base/"status.json",{**row,"heartbeat":time.time()-background.START_TIMEOUT-1})
        self.assertFalse(background.snapshot()["active"])
        self.assertEqual(background.worker_main(session),2)
        self.assertFalse(background.snapshot()["active"])
    def test_purge_requires_explicit_approval_and_stop_nonce_isolation(self):
        # Elevated test runners must not enable real auto-remediation.
        p=monitor.Policy((self.folder,),confirmed="purge",native_notifications=False)
        with patch.object(core,"elevated",return_value=False):
            with self.assertRaises(ValueError):background.start(p,launcher=lambda _:None)
        with background.lock(self.base/"gate.lock") as acquired:
            self.assertTrue(acquired);session,row=background._reserve(self.base,self.policy,False)
        background._write(self.base/"stop.json",{"schema":1,"session":"0"*32})
        self.assertFalse(background._stop_requested(self.base,session))
        self.assertTrue(background.request_stop())
        self.assertEqual(background.snapshot()["phase"],"stopped")
        self.assertEqual(background.worker_main(session),2)
        self.assertFalse(background._stop_requested(self.base,session))
    def test_maintenance_blocks_launch(self):
        with background.maintenance():
            with self.assertRaises(background.Busy):background.start(self.policy,launcher=lambda _:self.fail("Unexpected launch"))
    def test_untrusted_control_path_refused_without_touching_target(self):
        if os.name=="nt":self.skipTest("Native Windows symlink creation may be unavailable")
        target=self.home/"outside";target.write_text("untouched")
        (self.base/"status.json").symlink_to(target)
        self.assertEqual(background.snapshot()["phase"],"failed")
        # A bad control record is never followed or rewritten through its link.
        self.assertEqual(target.read_text(),"untouched")
        (self.base/"status.json").unlink()

if __name__=="__main__":unittest.main()
