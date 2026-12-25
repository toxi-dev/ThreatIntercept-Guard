"""Small native UI for reviewed knowledge; app shell remains in gui.py."""
from __future__ import annotations

import tkinter as tk
import webbrowser
from tkinter import ttk, filedialog, messagebox, simpledialog
from . import core, reviewed_intel as knowledge

VERDICT_LABEL = {"malicious":"Reported malicious", "false_positive":"False positive", "revoked":"Revoked"}
LABEL_VERDICT = {value:key for key,value in VERDICT_LABEL.items()}
EVIDENCE_LABEL = {
    "user_review":"Personal review",
    "process_observation":"Process observation",
    "engine_detection":"Reported local engine detection",
    "trusted_hash_match":"Reported trusted-hash match",
    "multiple_reported_matches":"Reported multiple sources",
}

def _busy(app):
    # Avoid blocking a long scan's read snapshot or competing with installing.
    if app.scan_running or app.update_running:
        messagebox.showwarning("Reviewed knowledge", "Finish the current scan or update first.", parent=app.root)
        return True
    return False

def review_dialog(app, sha256=None, evidence="user_review", parent=None, changed=None):
    """Offer explicit classification of a user-entered or verified finding hash."""
    parent = parent or app.root
    if _busy(app):
        return
    if sha256 is None:
        sha256 = simpledialog.askstring("Review an exact SHA-256",
                    "Enter only the 64-character hexadecimal SHA-256 digest. No file or path is needed.",
                    parent=parent)
        if not sha256:
            return
        sha256 = sha256.strip()
    try:
        sha256 = knowledge.digest_value(sha256)
        old = knowledge.lookup(sha256)
    except Exception as exc:
        messagebox.showwarning("Reviewed knowledge", core.safe_display(str(exc)), parent=parent)
        return
    popup = tk.Toplevel(parent)
    popup.title("Review SHA-256")
    popup.transient(parent)
    popup.geometry("610x375")
    body = ttk.Frame(popup, padding=18)
    body.pack(fill="both", expand=True)
    ttk.Label(body, text="Record a local review", font=("TkDefaultFont", 14, "bold")).pack(anchor="w")
    ttk.Label(body, text=sha256, wraplength=560).pack(anchor="w", pady=(8,8))
    ttk.Label(body, text="Evidence: " + EVIDENCE_LABEL[evidence] +
              ". A report alone never confirms malware or permits deletion.",
              wraplength=550, justify="left").pack(anchor="w")
    choices = ("malicious","false_positive","revoked") if old else ("malicious","false_positive")
    verdict = tk.StringVar(value="")
    for choice in choices:
        ttk.Radiobutton(body, text=VERDICT_LABEL[choice], value=choice,
                        variable=verdict).pack(anchor="w", pady=(8,0))
    if old:
        ttk.Label(body, text="Previous review: " + VERDICT_LABEL[old["verdict"]] +
                  " (revision " + str(old["revision"]) + ")",
                  wraplength=550).pack(anchor="w", pady=(8,0))
    ttk.Label(body, text="Saved locally as hash-only context. False positive and revoke do not override scanner detections. No uploads.",
              wraplength=550, justify="left").pack(anchor="w", pady=(10,8))
    buttons = ttk.Frame(body); buttons.pack(fill="x")
    def save():
        value = verdict.get()
        if not value:
            messagebox.showinfo("Review SHA-256", "Choose a verdict first.", parent=popup)
            return
        if not messagebox.askyesno("Confirm review",
            "Save your classification of this exact SHA-256 locally? It does not isolate a file, mark it safe, or share anything.",
            parent=popup):
            return
        try:
            knowledge.review_digest(sha256, value, evidence=evidence, confirmed=True)
        except Exception as exc:
            messagebox.showerror("Reviewed knowledge", core.safe_display(str(exc)), parent=popup)
            return
        popup.destroy()
        if changed:
            changed()
    ttk.Button(buttons, text="Save local review", style="Accent.TButton", command=save).pack(side="left")
    ttk.Button(buttons, text="Cancel", command=popup.destroy).pack(side="left", padx=8)
    # Do not acquire a second modal grab when opened from the manager.
    popup.focus_set()
    return popup

def review_selected_finding(app):
    if not hasattr(app,"result_table") or not app.result_table.winfo_exists():
        return
    rows = app.result_table.selection()
    if not rows:
        messagebox.showinfo("Review SHA-256","Select a scan finding first.",parent=app.root)
        return
    item = app.row_map.get(rows[0])
    if not item or not item.sha256 or item.status in ("skipped","incomplete","errors"):
        messagebox.showwarning("Review SHA-256","This finding has no complete, stable measured digest.",parent=app.root)
        return
    evidence = "engine_detection" if item.confirmed and item.status == "detected" else "user_review"
    review_dialog(app,item.sha256,evidence)

def history_dialog(app):
    """Show local reviews and untrusted imported assertions separately."""
    if _busy(app):
        return
    popup=tk.Toplevel(app.root);popup.title("Reviewed threat knowledge")
    popup.transient(app.root);popup.geometry("925x560")
    body=ttk.Frame(popup,padding=16);body.pack(fill="both",expand=True)
    ttk.Label(body,text="Reviewed threat knowledge",font=("TkDefaultFont",15,"bold")).pack(anchor="w")
    ttk.Label(body,text="Local classifications guide review. Community contributions are unsigned claims; they cannot authorize quarantine or permanent deletion.",
              wraplength=850,justify="left").pack(anchor="w",pady=(5,8))
    toolbar=ttk.Frame(body);toolbar.pack(fill="x")
    source=tk.StringVar(value="local")
    displayed=tk.StringVar()
    rows={}
    table_holder=ttk.Frame(body);table_holder.pack(fill="both",expand=True,pady=8)
    table=ttk.Treeview(table_holder,columns=("hash","verdict","evidence","revision","date"),show="headings",selectmode="extended")
    for col,name,w in (("hash","SHA-256",260),("verdict","Verdict",132),("evidence","Claimed evidence",200),
                       ("revision","Revision",60),("date","Reviewed (UTC)",150)):
        table.heading(col,text=name);table.column(col,width=w,minwidth=60,stretch=col in ("hash","evidence"))
    bar=ttk.Scrollbar(table_holder,orient="vertical",command=table.yview);table.configure(yscrollcommand=bar.set)
    bar.pack(side="right",fill="y");table.pack(side="left",fill="both",expand=True)
    def refresh():
        try:
            count=knowledge.counts()
            records=knowledge.list_reviews(imported=source.get()=="imported")
        except Exception as exc:
            messagebox.showerror("Reviewed knowledge",core.safe_display(str(exc)),parent=popup)
            return
        table.delete(*table.get_children()); rows.clear()
        for row in records:
            key=row["record_id"];rows[key]=row
            table.insert("","end",iid=key,values=(row["sha256"],VERDICT_LABEL[row["verdict"]],
                        EVIDENCE_LABEL[row["evidence"]],row["revision"],row["reviewed_at"]))
        displayed.set(f"{count['local']:,} local reviews · {count['imported']:,} imported claims · Showing {len(records):,} latest records")
        state="normal" if source.get()=="local" else "disabled"
        revise.configure(state=state);export.configure(state=state);copy.configure(state=state)
    ttk.Radiobutton(toolbar,text="My reviews",variable=source,value="local",command=refresh).pack(side="left",padx=(0,12))
    ttk.Radiobutton(toolbar,text="Imported claims",variable=source,value="imported",command=refresh).pack(side="left")
    ttk.Label(toolbar,textvariable=displayed).pack(side="right")
    controls=ttk.Frame(body);controls.pack(fill="x")
    def add():
        review_dialog(app,parent=popup,changed=refresh)
    def revise_selected():
        ids=table.selection()
        if len(ids)!=1 or source.get()!="local":
            messagebox.showinfo("Review SHA-256","Select one of your local reviews.",parent=popup);return
        review_dialog(app,rows[ids[0]]["sha256"],parent=popup,changed=refresh)
    def export_selected():
        ids=table.selection()
        if source.get()!="local" or not 1<=len(ids)<=knowledge.MAX_PACKET_RECORDS:
            messagebox.showinfo("Export contribution","Select 1–25 of your local reviews.",parent=popup);return
        if not messagebox.askyesno("Consent to export hash-only contribution",
            "Export only the selected SHA-256 digests, verdicts, claimed evidence, confidence categories, record IDs, revisions and UTC review times? "
            "Hashes can identify a known file. No filenames, file bytes, accounts or process details are included. "
            "Guard will create a local JSON file and will not upload it. Share it only with a trusted reviewer.",
            parent=popup):return
        path=filedialog.asksaveasfilename(parent=popup,defaultextension=".json",
                                          filetypes=[("Contribution JSON","*.json")])
        if not path:return
        try:
            knowledge.export_packet(path,[rows[i]["sha256"] for i in ids],confirmed=True)
            messagebox.showinfo("Export contribution","Local contribution packet saved. Nothing was uploaded.",parent=popup)
        except Exception as exc:
            messagebox.showerror("Export contribution",core.safe_display(str(exc)),parent=popup)
    def copy_selected():
        ids=table.selection()
        if source.get()!="local" or not 1<=len(ids)<=knowledge.MAX_PACKET_RECORDS:
            messagebox.showinfo("Copy contribution","Select 1–25 of your local reviews.",parent=popup);return
        if not messagebox.askyesno("Copy hash-only contribution",
            "Copy only the selected SHA-256 digests and structured review information to the system clipboard? "
            "Clipboard history or synchronization may retain the packet. No files, paths, accounts or process details are included, and Guard will not upload it.",
            parent=popup):return
        try:
            packet=knowledge.make_packet([rows[i]["sha256"] for i in ids],confirmed=True).decode("utf-8")
            popup.clipboard_clear();popup.clipboard_append(packet)
            messagebox.showinfo("Contribution ready","Open the private ThreatIntercept review dashboard, sign in, and paste the packet into Guard intelligence. Nothing has been submitted.",parent=popup)
        except Exception as exc:
            messagebox.showerror("Copy contribution",core.safe_display(str(exc)),parent=popup)
    def open_dashboard():
        if messagebox.askyesno("Private ThreatIntercept dashboard","Open the official private review dashboard in your default browser? No contribution or login data is transmitted by Guard.",parent=popup):
            webbrowser.open("https://threat.toxitechnetwork.org/?view=guard",new=2)
    def import_selected():
        path=filedialog.askopenfilename(parent=popup,filetypes=[("Contribution JSON","*.json")])
        if not path:return
        try:
            data=knowledge.read_packet_file(path);records=knowledge.parse_packet(data)
            if not messagebox.askyesno("Import contribution",
                    f"Import {len(records)} hash-only claim(s) as unverified, review-only context? "
                    "No file will be moved, deleted, uploaded or marked safe.",parent=popup):return
            result=knowledge.import_packet(data,confirmed=True)
            messagebox.showinfo("Import contribution",
                    f"Updated {result['updated']}, duplicates {result['duplicates']}, stale {result['stale']}. "
                    "Claims remain review only.",parent=popup)
            source.set("imported");refresh()
        except Exception as exc:
            messagebox.showerror("Import contribution",core.safe_display(str(exc)),parent=popup)
    ttk.Button(controls,text="New hash review",command=add,style="Accent.TButton").pack(side="left",padx=(0,6))
    revise=ttk.Button(controls,text="Revise / revoke",command=revise_selected);revise.pack(side="left",padx=(0,6))
    export=ttk.Button(controls,text="Export selected",command=export_selected);export.pack(side="left",padx=(0,6))
    copy=ttk.Button(controls,text="Copy selected",command=copy_selected);copy.pack(side="left",padx=(0,6))
    ttk.Button(controls,text="Import packet",command=import_selected).pack(side="left",padx=(0,6))
    ttk.Button(controls,text="Refresh",command=refresh).pack(side="right")
    dash=ttk.Frame(body);dash.pack(fill="x",pady=(8,0))
    ttk.Button(dash,text="Open private review dashboard",command=open_dashboard).pack(side="left")
    ttk.Label(dash,text="Copy an approved packet, then import it after signing in.").pack(side="left",padx=8)
    refresh()
    return popup

def controls(app, parent):
    """Attach the compact controls inside Threat intelligence card."""
    row=app.frame(parent);row.pack(fill="x",pady=(8,0))
    ttk.Button(row,text="Review a SHA-256",command=lambda:review_dialog(app)).pack(side="left",padx=(0,8))
    ttk.Button(row,text="Reviewed knowledge",command=lambda:history_dialog(app)).pack(side="left")
    try:
        count=knowledge.counts()
        status=f"{count['local']:,} reviewed hashes · {count['imported']:,} imported claims"
    except Exception:
        status="Reviewed knowledge unavailable"
    ttk.Label(parent,text=status+" · Local only; never auto-purge.").pack(anchor="w",pady=(5,0))
