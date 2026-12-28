import unittest
from guard.coverage import state

class CoverageTests(unittest.TestCase):
    def health(self,**changes):
        h=dict(time=100,scope="device",sweeps=1,pending=0,errors=0,skipped=0,warning="Polling, not instant execution blocking.")
        h.update(changes)
        return h
    def test_completed_device_is_monitoring_not_instant_blocking(self):
        self.assertEqual(state(self.health(),101,True),"monitoring")
    def test_pending_or_no_completed_sweep(self):
        self.assertEqual(state(self.health(pending=1),101,True),"pending")
        self.assertEqual(state(self.health(sweeps=0),101,True),"pending")
    def test_actual_limited_coverage_not_green(self):
        for h in (self.health(errors=1),self.health(skipped=1),self.health(warning="Folder entry cap reached")):
            self.assertEqual(state(h,101,True),"limited")
        self.assertEqual(state(self.health(),101,False),"engine")
    def test_unknown_stale_future_or_nonfinite(self):
        self.assertEqual(state(None,101,True),"starting")
        for t in (220,99,float("nan"),float("inf")):
            self.assertEqual(state(self.health(),t,True),"stale")
    def test_folder_scope(self):
        self.assertEqual(state(self.health(scope="folder",warning="",sweeps=0),101,True),"monitoring")
