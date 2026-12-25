"""Login opt-in fixtures only: no host startup keys or files touched."""
import os, tempfile, unittest, sys
from pathlib import Path
from unittest.mock import patch, Mock
from guard import login_startup as login, monitor

class LoginTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home=Path(self.temp.name)
        self.contexts=[patch.object(login.Path,"home",return_value=self.home),patch.dict(os.environ,{"XDG_CONFIG_HOME":str(self.home/"config")}),patch.object(login.core,"elevated",return_value=False),patch.object(login,"_installed",return_value=True)]
        for p in self.contexts:p.start();self.addCleanup(p.stop)
        self.entry=self.home/"config/autostart"/login.ENTRY
    @unittest.skipIf(os.name=="nt","Linux fixture")
    def test_default_and_explicit_registration(self):
        self.assertEqual(login.status()["state"],"off")
        self.assertFalse(self.entry.exists())
        self.assertEqual(login.set_enabled(True)["state"],"enabled")
        raw=self.entry.read_bytes()
        self.assertEqual(raw,login._linux_entry())
        self.assertEqual(login.set_enabled(True)["state"],"enabled")
        self.assertEqual(self.entry.read_bytes(),raw)
        self.assertEqual(login.set_enabled(False)["state"],"off")
        self.assertFalse(self.entry.exists())
    @unittest.skipIf(os.name=="nt","Linux fixture")
    def test_changed_entry_and_symlink(self):
        login.set_enabled(True)
        raw=b"manually edited entry\n";self.entry.write_bytes(raw)
        self.assertEqual(login.status()["state"],"changed")
        for value in (True,False):
            with self.assertRaises(ValueError):login.set_enabled(value)
            self.assertEqual(self.entry.read_bytes(),raw)
        self.entry.unlink()
        dest=self.home/"not-ours";dest.write_bytes(raw);self.entry.symlink_to(dest)
        self.assertEqual(login.status()["state"],"unavailable")
        with self.assertRaises(PermissionError):login.set_enabled(False)
        self.assertEqual(dest.read_bytes(),raw)
    @unittest.skipIf(os.name=="nt","Linux fixture")
    def test_upgrade_preserves_opt_in(self):
        login.migrate_linux_install(login.__version__)
        self.assertFalse(self.entry.exists())
        login.set_enabled(True)
        new="99.0.0";launcher=login._linux_launcher(new);launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\nexit 0\n");launcher.chmod(0o700)
        login.migrate_linux_install(new)
        self.assertEqual(self.entry.read_bytes(),login._linux_entry(new))
        self.assertEqual(login.status()["state"],"stale")
        login.set_enabled(False);self.assertFalse(self.entry.exists())
    def test_elevated_or_portable_refused(self):
        with patch.object(login.core,"elevated",return_value=True),patch.object(login,"_windows_read",side_effect=AssertionError),patch.object(login,"_linux_read",side_effect=AssertionError):
            for value in (True,False):
                with self.assertRaises(PermissionError):login.set_enabled(value)
            self.assertEqual(login.login_main(),2)
        with patch.object(login,"_installed",return_value=False):
            with self.assertRaises(ValueError):login.set_enabled(True)
    def test_login_policy_fixed_and_duplicates(self):
        with patch.object(login,"status",return_value={"eligible":True,"state":"enabled"}),patch.object(login.background,"snapshot",return_value={"active":False}),patch.object(login.background,"start") as start:
            self.assertEqual(login.login_main(),0)
            start.assert_called_once_with(monitor.Policy((),"notify",False,True,scope="device"),allow_purge=False,observe_processes=False)
        with patch.object(login,"status",return_value={"eligible":True,"state":"off"}),patch.object(login.background,"start") as start:
            self.assertEqual(login.login_main(),2);start.assert_not_called()
        with patch.object(login,"status",return_value={"eligible":True,"state":"enabled"}),patch.object(login.background,"snapshot",return_value={"active":True}),patch.object(login.background,"start") as start:
            self.assertEqual(login.login_main(),0);start.assert_not_called()
    @unittest.skipIf(os.name=="nt","Linux fixture")
    def test_conflicting_upgrade_preserves_user_edit(self):
        login.set_enabled(True);self.entry.write_bytes(b"edited")
        with self.assertRaises(ValueError):login.migrate_linux_install("99.0.0")
        self.assertEqual(self.entry.read_bytes(),b"edited")

class WindowsRegistryFixture(unittest.TestCase):
    @unittest.skipUnless(os.name=="nt","Windows API fixture")
    def test_run_value_updates_and_conflicts(self):
        # Redirect all registry access to a disposable named subkey rather than
        # HKCU Run (the test must not register a real Windows startup entry).
        import uuid,winreg
        key=r"Software\ThreatInterceptGuardTests"+"\\"+uuid.uuid4().hex
        target=r'"C:\Fixture\ThreatInterceptGuard.exe" --login-protection'
        try:
            with patch.object(login,"RUN_KEY",key),patch.object(login,"_windows_command",return_value=target),patch.object(login,"_installed",return_value=True),patch.object(login.core,"elevated",return_value=False):
                self.assertEqual(login.status()["state"],"off")
                self.assertEqual(login.set_enabled(True)["state"],"enabled")
                self.assertEqual(login._windows_read(),(target,winreg.REG_SZ))
                self.assertEqual(login.set_enabled(False)["state"],"off")
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key,0,winreg.KEY_SET_VALUE) as k:winreg.SetValueEx(k,login.NAME,0,winreg.REG_SZ,"user edited")
                self.assertEqual(login.status()["state"],"changed")
                for enabled in (True,False):
                    with self.assertRaises(ValueError):login.set_enabled(enabled)
                self.assertEqual(login._windows_read(),("user edited",winreg.REG_SZ))
        finally:
            try:winreg.DeleteKey(winreg.HKEY_CURRENT_USER,key)
            except FileNotFoundError:pass

if __name__=="__main__":unittest.main()
