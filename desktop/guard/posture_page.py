"""Native device health view. Read-only snapshot, asynchronous refresh."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk
from . import posture

def show(app):
    # Import the current desktop theme at runtime. This leaves main GUI
    # lifecycle, monitoring and updater handlers unchanged.
    from .gui import BG,PANEL,TEXT,MUTED,GREEN,AMBER,BORDER
    state=getattr(app,"_device_health",None)
    if state is None:
        state=posture.Refresh();app._device_health=state
    hero=app.card("Device health","A local, read-only snapshot of your device's operating system, resource availability and reported security posture. No settings are changed and no information is uploaded.")
    line=app.frame(hero);line.pack(fill="x",pady=(12,0))
    caption=tk.StringVar(value="Preparing local checks…")
    app.label(line,textvariable=caption,size=10,fg=MUTED,wraplength=430,justify="left").pack(side="left",fill="x",expand=True)
    button=ttk.Button(line,text="Refresh checks",style="Accent.TButton")
    button.pack(side="right",padx=(8,0))
    container=app.frame(app.body,BG);container.pack(fill="x")
    app.device_health_status=caption;app.device_health_refresh=button
    def render():
        if not container.winfo_exists():return
        for child in container.winfo_children():child.destroy()
        snap=state.snapshot
        if snap is None:
            c=app.card("Local checks",
                "Checking available system information. Some settings are restricted by the operating system." if state.running else "The current snapshot is unavailable. Use Refresh checks to try again.",parent=container)
            return
        colors={"enabled":GREEN,"attention":AMBER,"observed":TEXT,"unknown":MUTED}
        labels={"enabled":"Enabled","attention":"Review","observed":"Observed","unknown":"Unknown"}
        for title,rows in (("System overview",snap.system),("Security posture",snap.protection)):
            card=app.card(title,parent=container)
            for i,check in enumerate(rows):
                if i:app.frame(card,BORDER,height=1).pack(fill="x",pady=(8,8))
                row=app.frame(card);row.pack(fill="x",pady=(6,0))
                row.grid_columnconfigure(0,weight=1)
                app.label(row,check.title,11,TEXT,PANEL,True,wraplength=350).grid(row=0,column=0,sticky="w")
                app.label(row,labels.get(check.state,"Unknown"),9,colors.get(check.state,MUTED),PANEL,True).grid(row=0,column=1,sticky="e",padx=(10,0))
                app.label(card,check.value,12,colors.get(check.state,TEXT),PANEL,True,wraplength=650,justify="left").pack(anchor="w",pady=(4,2))
                app.label(card,check.detail,9,MUTED,PANEL,wraplength=680,justify="left").pack(anchor="w")
                if check.advice:
                    app.label(card,check.advice,9,TEXT,PANEL,wraplength=680,justify="left").pack(anchor="w",pady=(4,2))
        app.label(container,"Unknown means Guard could not verify the setting, not that it is disabled. A positive status confirms only the specific check, not overall device safety.",9,MUTED,BG,wraplength=740,justify="left").pack(anchor="w",pady=(2,9))
    def update_status():
        if state.running:
            caption.set("Refreshing local checks…"+(" Last snapshot kept visible." if state.snapshot else ""))
            button.configure(state="disabled")
        elif state.error:
            caption.set("Refresh failed. "+("Previous snapshot from "+state.snapshot.checked_at.replace("T"," ").replace("+00:00"," UTC")+" retained." if state.snapshot else "Try again."))
            button.configure(state="normal")
        elif state.snapshot:
            timestamp=state.snapshot.checked_at.replace("T"," ").replace("+00:00"," UTC")
            caption.set("Checked "+timestamp)
            button.configure(state="normal")
        else:caption.set("No snapshot yet.")
    def poll():
        if app.closed or not container.winfo_exists():return
        changed=state.drain()
        if changed:render()
        update_status()
        if state.running:app.root.after(100,poll)
    def refresh():
        state.start();update_status()
        if state.snapshot is None:render()
        poll()
    button.configure(command=refresh)
    # Reuse an in-flight query, and don't repeatedly run OS commands just
    # because the user navigates back and forth. Refresh is always available.
    if not state.snapshot and not state.running:state.start()
    render();poll()

