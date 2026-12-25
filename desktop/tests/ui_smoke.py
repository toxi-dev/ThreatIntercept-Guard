"""Native Tk smoke checks and screenshot capture; only an isolated temporary home."""
from pathlib import Path
import os, sys, time, tkinter as tk, tempfile, subprocess
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from guard.gui import GuardApp
import guard.gui as gui

def exercise():
    with tempfile.TemporaryDirectory(prefix="guard-ui-qa-") as home:
        os.environ["HOME"]=home;os.environ["USERPROFILE"]=home
        root=tk.Tk()
        try:
            root.geometry("1250x830+0+0")
            errors=[]
            root.report_callback_exception=lambda t,v,tb:errors.append(str(v))
            app=GuardApp(root)
            root.geometry("1250x830+0+0");root.update_idletasks();root.update()
            assert app.overview_head.cget("text")=="Live protection is off"
            assert app.overview_metrics[0].cget("text")=="—"
            assert len(app.nav)==10
            assert app.overview_shield.winfo_ismapped()
            # No real-world scanning or protection changes: verify layout using harmless UI state only.
            app.monitor_running=True;app.monitor_status.set("Folder protection active · QA")
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · inspection pending"
            app.monitor_health={'warning':'Engine unavailable','pending':1,'time':time.monotonic()}
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · limited coverage"
            app.monitor_health={'warning':'','pending':0,'time':time.monotonic()}
            app.refresh_overview();assert app.overview_head.cget("text")=="Folder protection active"
            app.monitor_running=False;app.monitor_status.set("Folder monitoring off");app.refresh_overview()
            assert app.overview_head.cget("text")=="Live protection is off"
            for name in app.nav:
                app.show(name);root.update_idletasks();root.update()
                assert app.page==name and app.body.winfo_children(),name
            app.show("Web")
            assert not app.web_auto.get()
            with patch.object(app,"refresh_web_feed") as refresh:
                app.web_auto.set(True);app.toggle_web_auto();app.refresh_web_status();refresh.assert_called_once()
                app.web_auto.set(False);app.toggle_web_auto()
            app.show("Overview");root.update_idletasks();root.update()
            if os.environ.get("GUARD_UI_SCREENSHOT"):
                subprocess.run(["import","-window","root",os.environ["GUARD_UI_SCREENSHOT"]],check=True)
            assert not errors,errors
            print("PASS: native Tk navigation, real dashboard state and empty-history wording")
        finally:
            if "app" in locals():app.closed=True
            root.destroy()
if __name__=="__main__":exercise()
