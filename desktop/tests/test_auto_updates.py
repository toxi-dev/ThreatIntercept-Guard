"""No live network, native alerts, changes to OS or device files."""
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from guard import auto_updates as au, background, core, updates, release_config, __version__


def release(step=1):
    a,b,c=updates.version(__version__)
    return {"version":f"{a}.{b}.{c+step}","version_code":release_config.VERSION_CODE+step,
            "platform":"linux-x64","available":step>0,
            "artifact":{"name":"never-persist-this","url":"https://example.invalid/", "sha256":"0"*64,"size":1}}


class AutoUpdateTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.state=patch.object(core,"STATE",Path(self.t.name)/"guard")
        self.state.start()
        self.cancel=threading.Event()
        self.calls=[]
        self.alerts=[]
    def tearDown(self):
        self.state.stop();self.t.cleanup()
    def check(self,_cancel):
        self.calls.append(True);return release()
    def notify(self,ver):
        self.alerts.append(ver);return True
    def due(self):
        base=au.directory()
        with au._gate(base):
            row=au._read(base);row["due"]=0.;au._write(base,row)
    def test_default_off_and_manual_remains_available(self):
        self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
        self.assertFalse(core.STATE.exists())
        self.assertEqual(self.calls,[])
        self.assertEqual(au.manual_check(self.cancel,self.check),release())
        self.assertEqual(len(self.calls),1)
        self.assertFalse(au.snapshot()["enabled"])
        self.assertFalse(au.directory().joinpath("state.json").exists())
    def test_opt_in_rate_limit_dedup_and_persistence(self):
        row=au.set_enabled(True)
        self.assertTrue(row["enabled"])
        self.assertEqual(self.calls,[])
        result=au.run_due(self.cancel,self.check,self.notify)
        self.assertEqual(result["release"],release())
        self.assertEqual(self.alerts,[release()["version"]])
        row=au.snapshot()
        self.assertEqual(row["phase"],"available");self.assertEqual(row["notice"],"submitted")
        self.assertGreater(row["due"]-row["checked"],au.INTERVAL-2)
        raw=(au.directory()/"state.json").read_text()
        self.assertNotIn("never-persist-this",raw)
        self.assertNotIn("example.invalid",raw)
        self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
        self.assertEqual(len(self.calls),1)
        self.due();au.run_due(self.cancel,self.check,self.notify)
        self.assertEqual(len(self.calls),2);self.assertEqual(len(self.alerts),1)
        self.due();au.run_due(self.cancel,lambda _c:release(2),self.notify)
        self.assertEqual(self.alerts,[release()["version"],release(2)["version"]])
    def test_failed_or_invalid_check_does_not_notify_or_claim_current(self):
        au.set_enabled(True)
        def fail(_c):raise ValueError("private error details")
        for attempt in range(3):
            self.due();au.run_due(self.cancel,fail,self.notify)
            row=au.snapshot()
            self.assertEqual(row["phase"],"unavailable")
            self.assertEqual(row["failures"],attempt+1)
            self.assertGreaterEqual(row["due"]-row["checked"],au.RETRY_MIN*2**attempt-1)
            self.assertNotIn("private error details",(au.directory()/"state.json").read_text())
            self.assertIn("Latest version not established",au.status_text(row))
        self.assertEqual(self.alerts,[])
        self.due()
        au.run_due(self.cancel,lambda _c:{**release(),"available":False},self.notify)
        self.assertEqual(au.snapshot()["phase"],"unavailable")
    def test_shared_lock_prevents_gui_background_manual_collision(self):
        au.set_enabled(True);started=threading.Event();resume=threading.Event()
        def slow(_c):
            started.set();resume.wait(5);self.calls.append(True);return release()
        thread=threading.Thread(target=au.run_due,args=(self.cancel,slow,self.notify))
        thread.start()
        try:
            self.assertTrue(started.wait(3))
            self.assertTrue(au.snapshot()["checking_active"])
            self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
            with self.assertRaises(au.Busy):au.manual_check(self.cancel,self.check)
            self.assertEqual(self.calls,[])
        finally:
            resume.set();thread.join(6)
        self.assertEqual(len(self.calls),1)
        self.assertEqual(len(self.alerts),1)
    def test_separate_process_lock_refuses_duplicate_request(self):
        au.set_enabled(True)
        script="from pathlib import Path; import sys; from guard import auto_updates as au,background,core; core.STATE=Path(sys.argv[1]); base=au.directory(); lock=background.lock(base/'check.lock'); held=lock.__enter__(); print('held' if held else 'busy',flush=True); sys.stdin.readline(); lock.__exit__(None,None,None)"
        with subprocess.Popen([sys.executable,"-c",script,str(core.STATE)],text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(),"held")
                self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
                with self.assertRaises(au.Busy):au.manual_check(self.cancel,self.check)
                self.assertEqual(self.calls,[])
            finally:
                proc.stdin.write("\n");proc.stdin.flush()
                proc.wait(timeout=10)
        self.assertEqual(proc.returncode,0)
        au.run_due(self.cancel,self.check,self.notify)
        self.assertEqual(len(self.calls),1)
    def test_disable_while_pending_suppresses_results_and_notification(self):
        au.set_enabled(True)
        def check(_c):
            au.set_enabled(False)
            return release()
        self.assertIsNone(au.run_due(self.cancel,check,self.notify))
        self.assertFalse(au.snapshot()["enabled"])
        self.assertEqual(self.alerts,[])
        self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
    def test_native_unavailable_still_records_version_notice_once(self):
        au.set_enabled(True);attempted=[]
        def unavailable(v):attempted.append(v);return False
        au.run_due(self.cancel,self.check,unavailable)
        self.assertEqual(au.snapshot()["notice"],"unavailable")
        self.assertIn("Native notification unavailable",au.status_text())
        self.due();au.run_due(self.cancel,self.check,unavailable)
        self.assertEqual(attempted,[release()["version"]])
    def test_manual_check_respects_shared_schedule_without_toast(self):
        au.set_enabled(True)
        with patch.object(au,"notify_native") as note:
            self.assertEqual(au.manual_check(self.cancel,self.check),release())
            note.assert_not_called()
        self.assertEqual(au.snapshot()["notice"],"manual")
        self.due();au.run_due(self.cancel,self.check,self.notify)
        self.assertEqual(self.alerts,[])
    def test_invalid_private_state_and_rollback_fail_closed(self):
        au.set_enabled(True)
        base=au.directory()
        with au._gate(base):
            row=au._read(base);row["due"]=time.time()+au.INTERVAL+1800
            au._write(base,row)
        self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
        self.assertLessEqual(au.snapshot()["due"]-time.time(),au.INTERVAL)
        background._write(base/"state.json",{"enabled":"false"})
        self.assertTrue(au.snapshot()["error"])
        self.assertIsNone(au.run_due(self.cancel,self.check,self.notify))
        self.assertEqual(self.calls,[])
    def test_same_version_and_cancelled_do_not_alert(self):
        au.set_enabled(True)
        au.run_due(self.cancel,lambda _c:release(0),self.notify)
        self.assertEqual(au.snapshot()["phase"],"current")
        self.assertEqual(self.alerts,[])
        self.due()
        def check(cancel):cancel.set();return release()
        au.run_due(self.cancel,check,self.notify)
        self.assertEqual(au.snapshot()["phase"],"cancelled")
        self.assertEqual(self.alerts,[])
    def test_definitions_age_is_local_only(self):
        target=Path(self.t.name)/"definitions";target.mkdir()
        (target/"daily.cvd").write_bytes(b"synthetic harmless metadata")
        now=time.time()-60*3600;os.utime(target/"daily.cvd",(now,now))
        with patch.object(au.managed_engine,"defs_available",return_value=True),patch.object(au.managed_engine,"database_dir",return_value=target):
            text=au.definition_status()
        self.assertIn("2d 12h",text);self.assertIn("not verified signature freshness",text)
        self.assertIn("stopping live protection",text)
