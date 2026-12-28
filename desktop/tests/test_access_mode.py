import unittest
from unittest.mock import patch
from guard import core

class AccessModeTests(unittest.TestCase):
    def test_windows_token_modes(self):
        for token,mode in [((0,3),"admin_limited"),((0,1),"normal"),((1,2),"elevated"),((1,1),"elevated"),((1,3),"unknown"),((0,2),"unknown")]:
            with patch.object(core.os,"name","nt"),patch.object(core,"_windows_token_access",return_value=token):
                self.assertEqual(core.access_mode(),mode)
                self.assertEqual(core.elevated(),mode in ("elevated","unknown"))
                self.assertEqual(core.verified_elevated(),mode=="elevated")
    def test_query_failure_never_authorizes_privileged_operation(self):
        with patch.object(core.os,"name","nt"),patch.object(core,"_windows_token_access",side_effect=OSError("test")):
            self.assertTrue(core.elevated());self.assertFalse(core.verified_elevated())
            with self.assertRaises(PermissionError):core.defender_custom_scan("fixture")
            self.assertFalse(core.defender_update(None)[0])
    def test_admin_limited_text(self):
        self.assertIn("Administrator account, normal app session",core.access_description("admin_limited"))
