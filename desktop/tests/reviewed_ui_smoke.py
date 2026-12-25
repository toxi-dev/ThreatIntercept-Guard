"""Actual native reviewed knowledge widget smoke, isolated harmless fixture."""
import hashlib, json, os, sys, tempfile, tkinter as tk
from tkinter import ttk
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from guard import core, reviewed_intel as knowledge, reviewed_ui

def descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from descendants(child)

def button(widget,title):
    return next(x for x in descendants(widget) if isinstance(x,ttk.Button) and x.cget("text")==title)

def exercise():
    with tempfile.TemporaryDirectory(prefix="guard-review-ui-") as directory:
        root=tk.Tk();root.withdraw();app=SimpleNamespace(root=root,scan_running=False,update_running=False)
        root.report_callback_exception=lambda t,v,tb:(_ for _ in ()).throw(v)
        try:
            sha=hashlib.sha256(b"Harmless reviewed UI fixture").hexdigest()
            with patch.object(core,"STATE",Path(directory)/"state"):
                record=knowledge.review_digest(sha,confirmed=True)
                panel=reviewed_ui.history_dialog(app)
                root.update_idletasks();root.update()
                table=next(x for x in descendants(panel) if isinstance(x,ttk.Treeview))
                assert table.get_children()==(record["record_id"],)
                table.selection_set(record["record_id"])
                exported=Path(directory)/"contribution.json"
                with patch.object(reviewed_ui.messagebox,"askyesno",return_value=True), \
                     patch.object(reviewed_ui.filedialog,"asksaveasfilename",return_value=str(exported)), \
                     patch.object(reviewed_ui.messagebox,"showinfo"):
                    button(panel,"Export selected").invoke()
                assert knowledge.parse_packet(exported.read_bytes())==[record]
                dialog=reviewed_ui.review_dialog(app,sha,parent=panel)
                root.update_idletasks();root.update()
                next(x for x in descendants(dialog) if isinstance(x,ttk.Radiobutton) and x.cget("text")=="Revoked").invoke()
                with patch.object(reviewed_ui.messagebox,"askyesno",return_value=True):
                    button(dialog,"Save local review").invoke()
                assert knowledge.lookup(sha)["verdict"]=="revoked"
                button(panel,"Refresh").invoke()
                assert table.item(record["record_id"],"values")[1]=="Revoked"
                with patch.object(reviewed_ui.messagebox,"askyesno",return_value=True), \
                     patch.object(reviewed_ui.filedialog,"askopenfilename",return_value=str(exported)), \
                     patch.object(reviewed_ui.messagebox,"showinfo"):
                    button(panel,"Import packet").invoke()
                # Reimporting the user's own older packet never restores a claim.
                assert knowledge.lookup(sha)["verdict"]=="revoked"
                assert knowledge.counts()["imported"]==0
                print("PASS: native reviewed knowledge UI, explicit export/revoke, historical packet replay refused as authority")
        finally:root.destroy()
if __name__=="__main__":exercise()
