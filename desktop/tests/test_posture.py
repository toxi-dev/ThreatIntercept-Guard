"""Read-only posture parsers and native OS status checks."""
import json, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch, Mock
from guard import posture

class PostureTests(unittest.TestCase):
    def test_firewall_only_known_profiles_and_explicit_states(self):
        rows=[{"Name":n,"Enabled":"True"} for n in ("Domain","Private","Public")]
        self.assertEqual(posture.firewall_check({"firewall":rows}).state,"enabled")
        self.assertEqual(posture.firewall_check({"firewall":rows[:2]}).state,"unknown")
        rows[1]["Enabled"]="False"
        self.assertEqual(posture.firewall_check({"firewall":rows}).state,"attention")
        rows[1]["Enabled"]="NotConfigured"
        self.assertEqual(posture.firewall_check({"firewall":rows}).state,"unknown")
        rows.append({"Name":"private-network-name","Enabled":"False"})
        self.assertNotIn("private-network-name",repr(posture.firewall_check({"firewall":rows})))
        self.assertEqual(posture.firewall_check({"firewall":None}).state,"unknown")

    def test_missing_data_never_means_off(self):
        self.assertEqual(posture.secure_boot_check(None).state,"unknown")
        self.assertEqual(posture.secure_boot_check(0).state,"unknown")
        self.assertEqual(posture.secure_boot_check(False).value,"Disabled")
        self.assertEqual(posture.secure_boot_check(True).state,"enabled")
        self.assertEqual(posture.bitlocker_check({"conversion":1}).state,"unknown")
        self.assertEqual(posture.bitlocker_check({"conversion":1,"protection":2}).state,"unknown")
        self.assertEqual(posture.bitlocker_check({"conversion":0,"protection":1}).state,"unknown")

    def test_bitlocker_protection_distinguishes_conversion(self):
        self.assertEqual(posture.bitlocker_check({"conversion":1,"protection":1}).state,"enabled")
        self.assertEqual(posture.bitlocker_check({"conversion":1,"protection":0}).value,"Protection off")
        self.assertEqual(posture.bitlocker_check({"conversion":0,"protection":0}).value,"BitLocker not encrypting")
        for code in (2,3,4,5):self.assertEqual(posture.bitlocker_check({"conversion":code,"protection":0}).state,"attention")
        self.assertEqual(posture.bitlocker_check({"conversion":True,"protection":True}).state,"unknown")

    def test_defender_coexistence_and_unknown(self):
        self.assertEqual(posture.defender_check({"available":False}).state,"unknown")
        active={"available":True,"mode":"Normal (active)","enabled":True,"realtime":True,"service":True}
        self.assertEqual(posture.defender_check(active).state,"enabled")
        passive=dict(active,mode="Passive",realtime=False)
        row=posture.defender_check(passive)
        self.assertEqual(row.state,"attention")
        self.assertNotIn("no antivirus",row.detail.lower())
        self.assertEqual(posture.defender_check({"available":True,"mode":None,"enabled":True}).state,"unknown")

    def test_linux_efivars_require_explicit_one_byte(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"SecureBoot"
            self.assertEqual(posture.linux_secure_boot(p).state,"unknown")
            p.write_bytes(b"\x07\x00\x00\x00\x01")
            self.assertEqual(posture.linux_secure_boot(p).state,"enabled")
            p.write_bytes(b"\x07\x00\x00\x00\x00")
            self.assertEqual(posture.linux_secure_boot(p).state,"attention")
            p.write_bytes(b"\x07\x00\x00\x00\x00\x01")
            self.assertEqual(posture.linux_secure_boot(p).state,"unknown")

    def test_linux_encryption_positive_evidence_only(self):
        self.assertTrue(posture.crypt_layer({"blockdevices":[{"type":"lvm","children":[{"type":"crypt"}]}]}))
        self.assertFalse(posture.crypt_layer({"blockdevices":[{"type":"part","fstype":"crypto_LUKS"}]}))
        self.assertFalse(posture.crypt_layer({"blockdevices":[{"type":"part"}]}))
        self.assertFalse(posture.crypt_layer({"blockdevices":"invalid"}))

    def test_resource_values_and_thresholds(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"meminfo";p.write_text("MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n")
            self.assertEqual(posture.linux_memory(p),(1024**3,512*1024**2))
            p.write_text("MemTotal: 123 kB\nMemFree: 1 kB\n")
            self.assertIsNone(posture.linux_memory(p))
        self.assertEqual(posture.memory_check(None).state,"unknown")
        self.assertEqual(posture.memory_check((4*1024**3,512*1024**2)).state,"attention")
        self.assertEqual(posture.memory_check((4*1024**3,2*1024**3)).state,"observed")
        self.assertEqual(posture.disk_check((8*1024**3,6*1024**3)).state,"observed")
        self.assertEqual(posture.disk_check((8*1024**3,1*1024**3)).state,"attention")
        self.assertEqual(posture.disk_check((8,9)).state,"unknown")

    def test_fixed_command_ignores_stderr_and_malformed_output(self):
        result=Mock(returncode=0,stdout=b'{"secureBoot":true}',stderr=b'private-path')
        with patch("guard.posture.subprocess.run",return_value=result) as runner:
            self.assertEqual(posture._json_command(["test"],4),{"secureBoot":True})
            self.assertEqual(runner.call_args.kwargs["timeout"],4)
        result.stdout=b'not JSON'
        with patch("guard.posture.subprocess.run",return_value=result):
            self.assertEqual(posture._json_command(["test"],4),{})
        result.stdout=b' '*33000
        with patch("guard.posture.subprocess.run",return_value=result):
            self.assertEqual(posture._json_command(["test"],4),{})
        self.assertNotIn("Set-NetFirewall",posture.WINDOWS_QUERY)
        self.assertNotIn("KeyProtector",posture.WINDOWS_QUERY)
        self.assertIn("GetConversionStatus",posture.WINDOWS_QUERY)
        self.assertIn("GetProtectionStatus",posture.WINDOWS_QUERY)

    def test_ui_refresh_runs_once_and_keeps_old_result_on_failure(self):
        fixture=posture.Snapshot("2026-01-01T00:00:00+00:00",(),())
        state=posture.Refresh()
        with patch("guard.posture.collect",return_value=fixture) as collect:
            state.start();state.start()
            for _ in range(100):
                if state.drain():break
                time.sleep(.005)
            self.assertEqual(collect.call_count,1)
            self.assertEqual(state.snapshot,fixture)
        with patch("guard.posture.collect",side_effect=RuntimeError("private-path")):
            state.start()
            for _ in range(100):
                if state.drain():break
                time.sleep(.005)
            self.assertTrue(state.error)
            self.assertEqual(state.snapshot,fixture)

    def test_native_snapshot_read_only(self):
        # Actual host/runner status is read but never printed or persisted.
        snap=posture.collect()
        self.assertEqual({r.key for r in snap.system},{"os","memory","storage"})
        self.assertTrue(snap.protection)
        self.assertTrue(all(r.state in {"observed","enabled","attention","unknown"} for r in snap.system+snap.protection))
        self.assertTrue(all(len(r.detail)<1000 and len(r.value)<300 for r in snap.system+snap.protection))
        self.assertTrue(snap.checked_at.endswith("+00:00"))

