import sys
from pathlib import Path
from guard.gui import launch

def self_test(report):
    import tempfile, time, tkinter as tk
    from guard import core, gui
    with tempfile.TemporaryDirectory(prefix="guard-frozen-smoke-") as tmp:
        base=Path(tmp);core.STATE=base/"state";fixture=base/"fixture.txt";fixture.write_text("Harmless packaged smoke test")
        errors=[];gui.messagebox.showerror=lambda *a,**k:errors.append(str(a));gui.messagebox.showwarning=lambda *a,**k:errors.append(str(a))
        root=tk.Tk();root.withdraw();app=gui.GuardApp(root);root.withdraw()
        for page in ("Monitor","Link","Scan","Results","Quarantine","Privacy","History","Updates","Settings","Overview"):
            app.show(page);root.update_idletasks();root.update()
        app.show("Link");app.link_input.set("http://identity@safe.example:8080");app.link_check_button.invoke();root.update()
        assert all(x in app.link_result.get() for x in ("Destination: safe.example","before @","Plain HTTP","Non-default port")),app.link_result.get()
        app.history_enabled.set(False);app.selected_roots=[fixture];app.start("custom")
        end=time.monotonic()+20
        while app.scan_running and time.monotonic()<end:
            root.update();time.sleep(.03)
        assert not app.scan_running and app.last_summary is not None,errors
        assert app.last_summary["counts"]["files"]==1,app.last_summary
        assert not errors,errors
        app.show("Results");root.update_idletasks();app.closed=True;root.destroy()
    with Path(report).open("x",encoding="utf-8") as f:f.write("PASS: frozen Guard GUI initialized all pages and inspected one harmless fixture. No visible window or user files accessed.")
if len(sys.argv)==3 and sys.argv[1]=="--self-test":
    self_test(sys.argv[2])
else:
    launch()
