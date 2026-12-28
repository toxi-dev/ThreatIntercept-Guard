"""Native Tk smoke checks and screenshot capture; only an isolated temporary home."""
from pathlib import Path
import os, sys, time, tkinter as tk, tempfile, subprocess, hashlib
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from guard.gui import GuardApp
import guard.gui as gui
from guard import core, background, intel, monitor

def exercise():
    with tempfile.TemporaryDirectory(prefix="guard-ui-qa-") as home:
        os.environ["HOME"]=home;os.environ["USERPROFILE"]=home
        core.STATE=Path(home)/".threatintercept-guard";background.directory(True)
        root=tk.Tk()
        try:
            root.geometry("1250x830+0+0")
            errors=[]
            root.report_callback_exception=lambda t,v,tb:errors.append(str(v))
            app=GuardApp(root)
            root.geometry("1250x830+0+0");root.update_idletasks();root.update()
            end=time.monotonic()+10
            while (app.monitor_phase=="unknown" or app.web_loading or not app.auto_update.ready) and time.monotonic()<end:
                root.update();time.sleep(.02)
            assert app.overview_head.cget("text")=="Live protection is off"
            import threading
            real_snapshot=background.snapshot
            entered=threading.Event();release=threading.Event()
            def slow_snapshot():
                entered.set();release.wait(3)
                return real_snapshot()
            try:
                with patch.object(background,"snapshot",side_effect=slow_snapshot):
                    app._monitor_poll.invalidate()
                    # An earlier production poll may still own the single-flight
                    # slot. Pump the actual event loop and retry until our slow
                    # fixture read really starts; do not time the setup wait.
                    setup_deadline=time.monotonic()+8
                    while not entered.is_set() and time.monotonic()<setup_deadline:
                        app.monitor_next=0
                        app.refresh_background()
                        root.update()
                        time.sleep(.01)
                    assert entered.is_set(),"Slow fixture read never acquired poll slot"
                    ticks=[]
                    started=time.monotonic()
                    root.after(10,lambda:ticks.append(time.monotonic()))
                    end=started+.5
                    while not ticks and time.monotonic()<end:
                        root.update();time.sleep(.01)
                    assert ticks and ticks[0]-started<.5,"Tk event loop blocked by background status I/O"
            finally:release.set()
            app._monitor_poll.invalidate();app.refresh_background(force=True)
            # Updates navigation must not perform potentially slow hash index
            # counts or reviewed-knowledge counts on the Tk thread.
            from guard import reviewed_intel
            main_thread=threading.get_ident();gui_reads=[]
            def intel_fixture():
                if threading.get_ident()==main_thread:gui_reads.append("intel")
                return [{"name":"QA","count":12,"updated":"2026-01-01"}]
            def reviewed_fixture():
                if threading.get_ident()==main_thread:gui_reads.append("reviewed")
                return {"local":2,"imported":3,"history":0}
            with patch.object(intel,"sources",side_effect=intel_fixture),patch.object(reviewed_intel,"counts",side_effect=reviewed_fixture):
                app.metadata_refresh()
                app.show("Intelligence");root.update()
                end=time.monotonic()+8
                while "12 SHA-256 source entries" not in app.intel_update_title.get() and time.monotonic()<end:
                    root.update();time.sleep(.02)
                assert not gui_reads,gui_reads
                assert "12 SHA-256 source entries" in app.intel_update_title.get()
                assert "2 reviewed hashes" in app.reviewed_summary_text.get()
            app.metadata_refresh()
            app.show("Overview");root.update()
            assert app.overview_metrics[0].cget("text")=="—"
            assert len(app.nav)==15
            assert app.overview_shield.winfo_ismapped()
            assert not app.auto_update.enabled.get()
            # These are actual ttk controls, not mockups/canvas hitboxes.
            from tkinter import ttk
            assert isinstance(app.nav["Overview"],ttk.Button)
            assert app.nav["Overview"].cget("style")=="Selected.Nav.TButton"
            if os.name=="nt":
                assert not app.style.layout("Accent.TButton")[0][0].startswith("Guard.")
                assert not app.style.layout("Surface.TFrame")[0][0].startswith("Guard.")
                assert not app._surface_images, "Windows must not composite transparent nine-slice surfaces"
            else:
                assert app.style.layout("Accent.TButton")[0][0].startswith("Guard.")
                assert app.style.layout("Surface.TFrame")[0][0].startswith("Guard.")
                assert 0<len(app._surface_images)<=18
            previous=app.body
            real_monitor=app.page_monitor
            def invisible_construction():
                assert previous.winfo_ismapped()
                assert not app.body.winfo_ismapped()
                real_monitor()
                assert not app.body.winfo_ismapped()
            with patch.object(app,"page_monitor",side_effect=invisible_construction):
                app.show("Monitor")
            root.update()
            assert app.body.winfo_ismapped() and not previous.winfo_exists()
            assert app.canvas.itemcget(app.body_window,"window")==str(app.body)
            app.show("Overview");root.update()
            # Real native start control with the worker replaced by a fixture.
            # No whole-machine path is enumerated by this smoke test.
            app.show("Monitor");root.update_idletasks();root.update()
            assert app.monitor_scope.get()=="device" and not app.monitor_roots
            with patch("guard.gui.messagebox.askyesno",return_value=True),patch("guard.gui.filedialog.askdirectory",side_effect=AssertionError("Unexpected folder picker")),patch.object(background,"start") as worker:
                app.begin_monitor()
                assert worker.call_args.args[0].scope=="device" and worker.call_args.args[0].roots==()
                worker.assert_called_once()
                assert worker.call_args.kwargs["observe_processes"] is False
            app.monitor_processes.set(True)
            with patch("guard.gui.messagebox.askyesno",return_value=True),patch.object(background,"start") as worker:
                app.begin_monitor()
                assert worker.call_args.kwargs["observe_processes"] is True
            app.monitor_processes.set(False)

            app.monitor_running=False;app.monitor_status.set("Live protection off")
            app.show("Overview");root.update_idletasks();root.update()
            # No real-world scanning or protection changes: verify layout using harmless UI state only.
            app.monitor_next=time.monotonic()+10
            app.monitor_running=True;app.monitor_status.set("Folder protection active · QA")
            app.monitor_health=None
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · awaiting first inspection"
            app.monitor_health={'warning':'Engine unavailable','pending':1,'time':time.monotonic()}
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · limited coverage"
            app.monitor_health={'warning':'','pending':0,'time':time.monotonic()}
            app.refresh_overview();assert app.overview_head.cget("text")=="Selected folders monitoring"
            app.monitor_status.set("Device protection active · QA")
            app.monitor_health={"warning":"Polling, not instant execution blocking.","pending":0,"scope":"device","sweeps":1,"errors":0,"skipped":0,"time":time.monotonic()}
            app.refresh_overview();assert app.overview_head.cget("text")=="Accessible device monitoring"
            app.monitor_health["skipped"]=1
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · limited coverage"
            app.monitor_health["time"]=time.monotonic()+1
            app.refresh_overview();assert app.overview_head.cget("text")=="Monitoring · coverage unverified"
            app.monitor_running=False;app.monitor_status.set("Live protection off");app.refresh_overview();app.monitor_next=0
            assert app.overview_head.cget("text")=="Live protection is off"
            for name in app.nav:
                app.show(name);root.update_idletasks();root.update()
                assert app.page==name and app.body.winfo_children(),name
            # Actual navigation controls: switch the permanent rail, then
            # contextual tabs, without rebuilding an already active page.
            for group,pages in app.groups.items():
                app.rail[group].invoke();root.update_idletasks();root.update()
                assert app.current_group==group
                for name in pages:
                    app.nav[name].invoke();root.update_idletasks();root.update()
                    assert app.page==name and app.nav[name].winfo_ismapped()
                    children=tuple(app.body.winfo_children())
                    app.nav[name].invoke();root.update_idletasks();root.update()
                    assert tuple(app.body.winfo_children())==children
            # Resize/navigation bursts: leave the final layout settled with
            # no runaway Configure loop, and verify controls remain clickable.
            for w,h,name in ((860,580,"Overview"),(1100,700,"Monitor"),(900,620,"Scan"),(1250,830,"Overview")):
                app.navigate(name);root.geometry(f"{w}x{h}+0+0")
                for _ in range(3):root.update_idletasks();root.update()
                assert app.nav[name].winfo_ismapped()
                assert app.current_group==app.group_for[name]
            before=app._layout_passes
            for _ in range(20):root.update_idletasks();root.update()
            assert app._layout_passes-before<=3,("unexpected layout churn",before,app._layout_passes)
            assert all(button.winfo_ismapped() for button in app.rail.values())
            # At both normal and 860x580 sizes the true home shield and
            # both primary actions must be in the first visible viewport.
            for w,h in ((1250,830),(860,580)):
                root.geometry(f"{w}x{h}+0+0");app.show("Overview")
                for _ in range(3):root.update_idletasks();root.update()
                x0=app.canvas.winfo_rootx();y0=app.canvas.winfo_rooty()
                x1=x0+app.canvas.winfo_width();y1=y0+app.canvas.winfo_height()
                for control in (app.overview_shield,app.overview_manage_button,app.overview_quick_button):
                    assert control.winfo_ismapped(),("home control not mapped",w,h)
                    assert x0<=control.winfo_rootx()+2 and control.winfo_rootx()+control.winfo_width()<=x1+2 and y0<=control.winfo_rooty()+2 and control.winfo_rooty()+control.winfo_height()<=y1+2,("home action clipped",w,h,control.winfo_geometry())
            root.geometry("1250x830+0+0");root.update_idletasks();root.update()
            # Exercise sign-in opt-in without changing any real startup entry.
            with patch("guard.gui.login_startup.status",return_value={"state":"off","eligible":True,"detail":"Fixture"}),patch("guard.gui.login_startup.set_enabled") as login,patch("guard.gui.messagebox.askyesno",return_value=True):
                app.show("Settings");root.update()
                def widgets(w):
                    for child in w.winfo_children():
                        yield child
                        yield from widgets(child)
                button=next(w for w in widgets(app.body) if isinstance(w,ttk.Button) and w.cget("text")=="Enable at sign-in")
                button.invoke();login.assert_called_once_with(True)
            app.show("Link");app.link_input.set("http://identity@safe.example:8080");app.link_check_button.invoke();root.update()
            assert all(x in app.link_result.get() for x in ("Destination: safe.example","before @","Plain HTTP","Non-default port")),app.link_result.get()
            # Password input is masked and no query occurs before explicit click.
            from guard import breach
            app.show("Breach");root.update()
            assert app.breach_entry.cget("show")=="*"
            demo="harmless GUI password fixture"
            prefix,suffix=breach.password_parts(demo)
            with patch.object(breach.CLIENT,"lookup",return_value=42) as lookup:
                app.breach_entry.insert(0,demo);root.update()
                lookup.assert_not_called()
                app.breach_check_button.invoke();root.update()
                assert app.breach_entry.get()==""
                deadline=time.monotonic()+3
                while "EXPOSED" not in app.breach_result.get() and time.monotonic()<deadline:
                    root.update();time.sleep(.03)
                lookup.assert_called_once_with(prefix,suffix)
                assert "42" in app.breach_result.get() and demo not in app.breach_result.get()
                app.breach_clear_button.invoke();root.update()
                assert app.breach_result.get()=="Input and result cleared."
            with patch("guard.breach_page.webbrowser.open",return_value=True) as browser:
                app.breach_account_button.invoke();browser.assert_called_once_with("https://haveibeenpwned.com/")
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
            app.show("Intelligence");root.update();body=app.body
            # Real UI entry point: use an isolated benign indicator and prove
            # local provenance is rendered while the page remains stable.
            digest=hashlib.sha256(b"harmless UI fixture").hexdigest()
            intel.replace_source("UI research fixture","Offline QA source",(digest+"\tHarmless fixture\n").encode())
            app.indicator_input.set(digest);app.indicator_lookup_button.invoke()
            deadline=time.monotonic()+8
            while "UI research fixture" not in app.indicator_result.get() and time.monotonic()<deadline:
                root.update();time.sleep(.03)
            assert "UI research fixture" in app.indicator_result.get(),app.indicator_result.get()
            assert "Offline QA source" in app.indicator_result.get()
            assert app.body is body and not app.update_running
            app.show("Updates");root.update();body=app.body
            app.canvas.yview_moveto(.7);root.update()
            prior=app.canvas.yview()[0]
            app.queue.put(("download_progress",55,100));app.drain()
            assert app.update_percent.get()==55
            app.queue.put(("action","App update check",True,{"version":"0.3.17","version_code":20,"available":True,"artifact":{"name":"QA.tar.gz"}}))
            app.drain();assert app.body is body and abs(app.canvas.yview()[0]-prior)<.01
            app.show("Overview");app.show("Updates");root.update()
            assert app.update_percent.get()==55 and app.upbar.cget("variable")==str(app.update_percent)
            app.release=None;app.update_percent.set(0);app.update_status.set("Not checked yet")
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
                main_image=Path(os.environ["GUARD_UI_SCREENSHOT"])
                subprocess.run(["import","-window","root",str(main_image)],check=True)
                # Screenshot multiple real feature surfaces, not just overview.
                for page in ("Monitor","Scan","Processes","Health","Web","Breach","Updates"):
                    app.show(page)
                    for _ in range(3):root.update_idletasks();root.update()
                    image=main_image.with_name(main_image.stem+"-"+page.lower()+main_image.suffix)
                    subprocess.run(["import","-window","root",str(image)],check=True)
                app.show("Overview");root.update_idletasks();root.update()
            assert not errors,errors
            print("PASS: native Tk navigation, real dashboard state and empty-history wording")
            # ACTUAL native GUI entry point, with only this temporary home's
            # Downloads selected and native notifications disabled.
            folder=Path(home)/"Downloads";folder.mkdir()
            payload=b"Harmless closed-window native GUI review fixture"
            intel.replace_source("GUI QA","synthetic",(hashlib.sha256(payload).hexdigest()+"\n").encode())
            app.monitor_scope.set("folders");app.monitor_roots=[folder];app.monitor_native.set(False);app.show("Monitor")
            with patch("guard.gui.messagebox.askyesno",return_value=True):app.begin_monitor()
            deadline=time.monotonic()+35
            while background.snapshot().get("phase")!="running" and time.monotonic()<deadline:
                root.update();time.sleep(.1)
            running=background.snapshot()
            assert running["phase"]=="running",running
            session=running["session"]
            app.on_close();assert app.closed
            fixture=folder/"after-window-close.txt";fixture.write_bytes(payload)
            deadline=time.monotonic()+35
            while background.snapshot().get("alerts",0)<1 and time.monotonic()<deadline:time.sleep(.15)
            assert background.snapshot().get("alerts",0)>=1,background.snapshot()
            assert fixture.read_bytes()==payload
            # Reopen actual Tk Guard in the same fixture profile; no new process
            # is spawned, status and persistent alert history are attached.
            root=tk.Tk();root.report_callback_exception=lambda t,v,tb:errors.append(str(v));app=GuardApp(root)
            root.update()
            end=time.monotonic()+10
            while app.monitor_session!=session and time.monotonic()<end:
                root.update();time.sleep(.05)
            assert app.monitor_running and app.monitor_session==session,background.snapshot()
            assert any(r.get("path")==str(fixture) for r in app.monitor_alerts)
            assert background.snapshot()["session"]==session
            if os.name=="nt":
                # Real update action requests safe termination, waits for lifetime
                # lock release, then uses mocked signed installer handoff.
                release={"version":"0.3.17","version_code":20,"platform":"windows-x64","available":True,
                         "artifact":{"name":"ThreatIntercept-Guard-0.3.17-Windows-x64-Setup.exe","size":100}}
                staged=Path(home)/release["artifact"]["name"]
                app.release=release;app.show("Updates")
                assert core.access_mode() in ("normal","admin_limited","elevated"),core.access_mode()
                with patch.object(core,"elevated",return_value=True),patch("guard.gui.messagebox.showinfo") as access_warning,patch("guard.gui.updates.stage_windows_installer",side_effect=AssertionError("Elevated install attempted")):
                    app.download_update()
                    access_warning.assert_called_once()
                def verify_inactive(*a,**kw):
                    assert not background.snapshot()["active"],background.snapshot()
                    return staged
                # Shared maintenance gate held by download ensures that a new
                # monitor cannot appear between verification and staging.
                with patch.object(core,"elevated",return_value=False),patch("guard.gui.updates.windows_update_artifact",return_value=release["artifact"]),patch("guard.gui.updates.stage_windows_installer",side_effect=verify_inactive) as download,patch("guard.gui.updates.launch_windows_installer") as handoff,patch("guard.gui.filedialog.askdirectory",side_effect=AssertionError("Windows update opened a folder picker")),patch("guard.gui.messagebox.askyesno",return_value=True),patch.object(root,"destroy") as close:
                    app.download_update()
                    deadline=time.monotonic()+35
                    while not app.closed and time.monotonic()<deadline:
                        root.update();time.sleep(.05)
                    assert app.closed and close.called,errors
                    assert download.call_count==1 and handoff.call_count==1
                    assert handoff.call_args.args==(staged,release)
                print("PASS: native Windows GUI updater waits for real background worker stop before installer handoff.")
            else:
                app.stop_monitor()
                deadline=time.monotonic()+25
                while background.snapshot()["active"] and time.monotonic()<deadline:
                    root.update();time.sleep(.1)
                assert not background.snapshot()["active"],background.snapshot()
            assert not errors,errors
            print("PASS: actual native GUI start, close, harmless post-close alert, reopen attaches same worker, safe stop.")

        finally:
            # Always stop only our isolated fixture worker before temp cleanup.
            if background.snapshot()["active"]:
                try:background.request_stop()
                except Exception:pass
                deadline=time.monotonic()+25
                while background.snapshot()["active"] and time.monotonic()<deadline:time.sleep(.15)
            if "app" in locals():app.closed=True
            try:root.destroy()
            except tk.TclError:pass
def fail_unexpected_dialog(*args,**kwargs):
    raise AssertionError("Unexpected modal during native QA: "+repr(args[:2]))
if __name__=="__main__":
    with patch("guard.gui.messagebox.showwarning",side_effect=fail_unexpected_dialog),patch("guard.gui.messagebox.showerror",side_effect=fail_unexpected_dialog),patch("guard.gui.messagebox.showinfo",side_effect=fail_unexpected_dialog):
        exercise()
