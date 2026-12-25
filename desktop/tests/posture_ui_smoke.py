"""Optional native Device health QA, using harmless local fixtures."""
import os,sys,tempfile,time,tkinter as tk
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from guard.gui import GuardApp
from guard import posture
def exercise():
    with tempfile.TemporaryDirectory(prefix="guard-posture-ui-") as home:
        os.environ["HOME"]=home;os.environ["USERPROFILE"]=home
        root=tk.Tk()
        try:
            root.geometry("1000x720+0+0")
            errors=[]
            root.report_callback_exception=lambda t,v,tb:errors.append(str(v))
            app=GuardApp(root)
            fixture=posture.Snapshot("2026-01-01T00:00:00+00:00",
                (posture.Check("os","Operating system","observed","Local OS fixture","Version read only"),
                 posture.Check("memory","Available memory","attention","0.5 GiB available","Low memory","Close unused applications")),
                (posture.Check("secure_boot","Secure Boot","unknown","Unknown","Read access not available"),
                 posture.Check("firewall","Firewall policy","enabled","Reported enabled","Policy settings only")))
            with patch("guard.posture.collect",return_value=fixture) as collect:
                app.show("Health")
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and (not app._device_health.snapshot or app._device_health.running):
                    root.update();time.sleep(.03)
                assert app._device_health.snapshot==fixture and collect.call_count==1
                assert "2026-01-01" in app.device_health_status.get()
                app.device_health_refresh.invoke()
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and app._device_health.running:
                    root.update();time.sleep(.03)
                assert collect.call_count==2 and not app._device_health.running and not errors,errors
                def labels(w):
                    if isinstance(w,tk.Label):yield str(w.cget("text"))
                    for child in w.winfo_children():yield from labels(child)
                shown="\n".join(labels(app.body))
                assert all(x in shown for x in ("System overview","Security posture","Unknown","0.5 GiB available","Reported enabled")),shown
                root.geometry("860x580+0+0")
                for _ in range(3):root.update_idletasks();root.update()
                app.canvas.yview_moveto(1)
                for _ in range(3):root.update_idletasks();root.update()
                assert app.canvas.yview()[1]>=.999
                print("PASS: native Device health page, evidence labels, bounded background refresh, and compact scrolling.")
        finally:
            if "app" in locals():app.closed=True
            root.destroy()
if __name__=="__main__":exercise()

