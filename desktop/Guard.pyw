import sys
from pathlib import Path
if len(sys.argv)==3 and sys.argv[1]=='--protection-worker':
    from guard.background import worker_main
    raise SystemExit(worker_main(sys.argv[2]))
if sys.argv[1:]==["--login-protection"]:
    from guard.login_startup import login_main
    raise SystemExit(login_main())
from guard.gui import launch

def self_test(report):
    import tempfile, time, tkinter as tk, os, hashlib
    from guard import core, gui, background, intel
    with tempfile.TemporaryDirectory(prefix="guard-frozen-smoke-") as tmp:
        base=Path(tmp);os.environ["HOME"]=tmp;os.environ["USERPROFILE"]=tmp;core.STATE=base/".threatintercept-guard";background.directory(True);fixture=base/"fixture.txt";fixture.write_text("Harmless packaged smoke test")
        errors=[];gui.messagebox.showerror=lambda *a,**k:errors.append(str(a));gui.messagebox.showwarning=lambda *a,**k:errors.append(str(a))
        root=tk.Tk();root.withdraw();app=gui.GuardApp(root);root.withdraw()
        for page in ("Monitor","Link","Scan","Results","Quarantine","Privacy","History","Updates","Settings","Overview"):
            app.show(page);root.update_idletasks();root.update()
        app.show("Link");app.link_input.set("http://identity@safe.example:8080");app.link_check_button.invoke();root.update()
        assert all(x in app.link_result.get() for x in ("Destination: safe.example","before @","Plain HTTP","Non-default port")),app.link_result.get()
        end=time.monotonic()+10
        while app.monitor_phase=="unknown" and time.monotonic()<end:
            root.update();time.sleep(.03)
        assert not app.monitor_running,app.monitor_status.get()
        app.history_enabled.set(False);app.selected_roots=[fixture];app.start("custom")
        end=time.monotonic()+20
        while app.scan_running and time.monotonic()<end:
            root.update();time.sleep(.03)
        assert not app.scan_running and app.last_summary is not None,errors
        assert app.last_summary["counts"]["files"]==1,app.last_summary
        assert not errors,errors
        app.show("Results");root.update_idletasks()
        # The exact packaged GUI executable spawns its own no-window worker.
        # This monitored folder and indicator are exclusively harmless fixtures.
        folder=base/"Downloads";folder.mkdir();payload=b"Harmless packaged background fixture"
        intel.replace_source("Packaged QA","synthetic",(hashlib.sha256(payload).hexdigest()+"\n").encode())
        gui.messagebox.askyesno=lambda *a,**k:True
        app.monitor_scope.set("folders");app.monitor_roots=[folder];app.monitor_native.set(False);app.show("Monitor");app.begin_monitor()
        try:
            end=time.monotonic()+30
            while background.snapshot().get("phase")!="running" and time.monotonic()<end:
                root.update();time.sleep(.1)
            active=background.snapshot()
            assert active["phase"]=="running",active
            session=active["session"]
            app.on_close();assert app.closed
            detected=folder/"after-close.txt";detected.write_bytes(payload)
            end=time.monotonic()+35
            while background.snapshot().get("alerts",0)<1 and time.monotonic()<end:time.sleep(.15)
            assert background.snapshot().get("alerts",0)>=1,background.snapshot()
            assert detected.read_bytes()==payload
            root=tk.Tk();root.withdraw();app=gui.GuardApp(root);root.withdraw()
            end=time.monotonic()+10
            while app.monitor_session!=session and time.monotonic()<end:
                root.update();time.sleep(.05)
            assert app.monitor_running and app.monitor_session==session
            assert any(x.get("path")==str(detected) for x in app.monitor_alerts)
            app.stop_monitor()
            end=time.monotonic()+20
            while background.snapshot()["active"] and time.monotonic()<end:root.update();time.sleep(.1)
            assert not background.snapshot()["active"],background.snapshot()
            assert not errors,errors
            app.closed=True;root.destroy()
        finally:
            if background.snapshot()["active"]:
                try:background.request_stop()
                except Exception:pass
                end=time.monotonic()+20
                while background.snapshot()["active"] and time.monotonic()<end:time.sleep(.15)
    with Path(report).open("x",encoding="utf-8") as f:f.write("PASS: frozen Guard GUI initialized pages, inspected harmless fixture, started real background worker, closed/reopened and detected harmless post-close fixture, stopped worker; no user files accessed.")
if len(sys.argv)==3 and sys.argv[1]=="--self-test":
    self_test(sys.argv[2])
else:
    launch()
