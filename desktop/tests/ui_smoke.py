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
            assert len(app.nav)==11
            assert app.overview_shield.winfo_ismapped()
            # Real native start control with the worker replaced by a fixture.
            # No whole-machine path is enumerated by this smoke test.
            app.show("Monitor");root.update_idletasks();root.update()
            assert app.monitor_scope.get()=="device" and not app.monitor_roots
            from guard import monitor
            with patch("guard.gui.messagebox.askyesno",return_value=True),patch("guard.gui.filedialog.askdirectory",side_effect=AssertionError("Unexpected folder picker")),patch.object(monitor,"DeviceMonitor") as worker:
                app.begin_monitor()
                app.monitor_worker.join(2)
                assert worker.call_args.args[0].scope=="device" and worker.call_args.args[0].roots==()
                worker.return_value.run.assert_called_once()
            app.monitor_running=False;app.monitor_status.set("Live protection off")
            app.show("Overview");root.update_idletasks();root.update()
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
            app.show("Link");app.link_input.set("http://identity@safe.example:8080");app.link_check_button.invoke();root.update()
            assert all(x in app.link_result.get() for x in ("Destination: safe.example","before @","Plain HTTP","Non-default port")),app.link_result.get()
            app.show("Web")
            assert not app.web_auto.get()
            with patch.object(app,"refresh_web_feed") as refresh:
                app.web_auto.set(True);app.toggle_web_auto();app.refresh_web_status();refresh.assert_called_once()
                app.web_auto.set(False);app.toggle_web_auto()
            # A populated alert arriving while the user is reviewing another alert
            # must not reset the page or change the selected review target.
            app.monitor_alerts=[{"time":"qa-old","status":"review","path":"local-demo-A","action":"Notification only"}]
            app.show("Monitor");root.update_idletasks();root.update()
            app.monitor_table.selection_set("0")
            app.monitor_alerts.append({"time":"qa-new","status":"review","path":"local-demo-B","action":"Notification only"})
            app.refresh_monitor_alerts()
            assert app.monitor_table.selection()==("1",)
            assert app.monitor_visible[1]["path"]=="local-demo-A"
            # Narrow-window scrolling must expose the bottom of every page.
            root.geometry("860x580+0+0")
            for name in app.nav:
                app.show(name);root.update_idletasks();root.update()
                app.canvas.yview_moveto(1)
                # Additional idle passes let label wrapping and Canvas window
                # geometry settle. A bottom scroll must stay at the bottom,
                # not require a second user scroll after reflow.
                for _ in range(3):root.update_idletasks();root.update()
                assert app.canvas.yview()[1]>=0.999, (name,app.canvas.yview())
                root.update_idletasks();root.update()
                assert app.canvas.yview()[1]>=0.999, (name,"unstable bottom",app.canvas.yview())
                assert app.nav[name].winfo_ismapped()
                # Selected navigation remains physically inside its viewport
                # even if Windows DPI scales rows taller than available space.
                nav=app.nav[name]
                top=app.nav_canvas.winfo_rooty()
                bottom=top+app.nav_canvas.winfo_height()
                assert top<=nav.winfo_rooty()+2 and nav.winfo_rooty()+nav.winfo_height()<=bottom+2,(name,nav.winfo_rooty(),top,bottom)
            # A new page starts at its true top, regardless of whether all
            # its controls fit in this platform's current font/DPI geometry.
            app.show("Updates")
            for _ in range(3):root.update_idletasks();root.update()
            low,high=app.canvas.yview()
            region=list(map(float,app.canvas.tk.splitlist(app.canvas.cget("scrollregion"))))
            measured=max(app.canvas.winfo_height(),app.body.winfo_reqheight())
            bbox=app.canvas.bbox(app.body_window)
            diag=(low,high,region,measured,app.canvas.winfo_height(),app.body.winfo_height(),bbox)
            assert low<=.001,("new page not at top",diag)
            assert abs((region[3]-region[1])-measured)<=2,("scrollregion does not enclose measured page",diag)
            assert app.body.winfo_height()>=app.body.winfo_reqheight(),("clipped page content",diag)
            assert bbox and bbox[3]-bbox[1]>=app.body.winfo_reqheight(),("canvas item clips natural content",diag)
            if measured>app.canvas.winfo_height()+2:
                assert high<1,("overflow not scrollable",diag)
            else:
                assert high>=.999,("fitting page unexpectedly scrolls",diag)
            if os.environ.get("GUARD_UI_SCREENSHOT"):
                image=Path(os.environ["GUARD_UI_SCREENSHOT"])
                subprocess.run(["import","-window","root",str(image.with_name(image.stem+"-compact"+image.suffix))],check=True)
            # Progress bar animation can continue without resetting on each queue drain.
            app.show("Scan");app.scan_running=True
            app.sync_progress();assert app._bar_running
            app.sync_progress();assert app._bar_running
            app.scan_running=False;app.sync_progress();assert not app._bar_running
            root.geometry("1250x830+0+0")
            app.show("Overview");root.update_idletasks();root.update()
            if os.environ.get("GUARD_UI_SCREENSHOT"):
                subprocess.run(["import","-window","root",os.environ["GUARD_UI_SCREENSHOT"]],check=True)
            assert not errors,errors
            print("PASS: native Tk navigation, real dashboard state and empty-history wording")
            if os.name=="nt":
                # Real GUI entry point: one consent, safe monitoring stop, managed
                # download, direct handoff. No folder picker or execution of fixture.
                app.monitor_running=True;app.monitor_cancel.clear()
                release={"version":"0.3.9","version_code":12,"platform":"windows-x64","available":True,
                         "artifact":{"name":"ThreatIntercept-Guard-0.3.9-Windows-x64-Setup.exe","size":100}}
                staged=Path(home)/release["artifact"]["name"]
                app.release=release;app.show("Updates")
                with patch("guard.gui.updates.windows_update_artifact",return_value=release["artifact"]),patch("guard.gui.updates.stage_windows_installer",return_value=staged) as download,patch("guard.gui.updates.launch_windows_installer") as handoff,patch("guard.gui.filedialog.askdirectory",side_effect=AssertionError("Windows update opened a folder picker")),patch("guard.gui.messagebox.askyesno",return_value=True),patch.object(root,"destroy") as close:
                    app.download_update()
                    assert app.monitor_cancel.is_set() and app.install_request is release
                    assert not download.called
                    app.queue.put(("monitor","stopped",{"scanned":0,"alerts":0}))
                    deadline=time.monotonic()+8
                    while not app.closed and time.monotonic()<deadline:
                        root.update();time.sleep(.03)
                    assert app.closed and close.called,errors
                    assert download.call_count==1 and handoff.call_count==1
                    assert handoff.call_args.args==(staged,release)
                print("PASS: native Windows GUI update consent, monitor stops before download, installer handoff and close.")

        finally:
            if "app" in locals():app.closed=True
            root.destroy()
if __name__=="__main__":exercise()
