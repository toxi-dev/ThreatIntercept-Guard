"""Small GUI integration controller; all network work lives in auto_updates."""
from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import ttk
from . import auto_updates
from .ui_poll import Poll


class Controller:
    """Instantiate once per app after its queue is initialized."""
    def __init__(self, app):
        self.app=app
        self.enabled=tk.BooleanVar(value=False)
        self.status=tk.StringVar(value="Checking saved update preference…")
        self.definitions=tk.StringVar(value="Checking local definition age…")
        self.poll=Poll();self.def_poll=Poll();self.ready=False;self.checkbox=None;self.pending=None
        self.stop=threading.Event()
        self.wake=threading.Event()
        self.next_poll=0.
        self.next_defs=0.
        self.root=app.root
        self.root.bind("<Destroy>",self._destroy,add="+")
        self.thread=threading.Thread(target=auto_updates.worker,args=(self.stop,self._post,self.wake),daemon=True)
        self.started=False

    def start(self):
        if not self.started and not self.stop.is_set():
            self.started=True;self.thread.start()

    def _post(self,result):
        if self.stop.is_set():return
        try:self.app.queue.put_nowait(("auto_update",result))
        except queue.Full:
            # Result is retained as version-only notice in private state.
            pass

    def _destroy(self,event):
        if event.widget is self.root:
            self.stop.set();self.wake.set()

    def toggle(self):
        try:
            row=auto_updates.set_enabled(bool(self.enabled.get()))
            self.status.set(auto_updates.status_text(row))
            self.wake.set()
        except (OSError,ValueError,TypeError,auto_updates.Busy):
            row=auto_updates.snapshot()
            self.enabled.set(row["enabled"])
            self.status.set("Could not save automatic update preference; previous setting remains in effect.")
        self.poll.invalidate()
        self.next_poll=time.monotonic()+5

    def controls(self,panel):
        """Add to existing application updates card, no navigation changes."""
        self.checkbox=ttk.Checkbutton(panel,text="Automatically check for app updates",variable=self.enabled,command=self.toggle,state="normal" if self.ready else "disabled")
        self.checkbox.pack(anchor="w",pady=(7,2))
        self.app.label(panel,"Optional signed release-channel checks every six hours while Guard is open or background protection runs. No automatic download or installation.",9,wraplength=730,justify="left").pack(fill="x",pady=(2,2))
        self.app.label(panel,textvariable=self.status,wraplength=730,justify="left").pack(fill="x",pady=(3,5))

    def definition_label(self,panel):
        self.app.label(panel,textvariable=self.definitions,wraplength=730,justify="left").pack(fill="x",pady=(5,3))

    def tick(self):
        """Call inside main Tk queue drain; disk reads throttled."""
        if self.stop.is_set():return
        now=time.monotonic()
        state=self.poll.take()
        if state is not None and state[0]:
            row=state[1];self.ready=True
            if self.enabled.get()!=row["enabled"]:self.enabled.set(row["enabled"])
            status=auto_updates.status_text(row)
            if self.status.get()!=status:self.status.set(status)
            if self.checkbox is not None and self.checkbox.winfo_exists() and str(self.checkbox.cget("state"))!="normal":self.checkbox.configure(state="normal")
            if self.pending is not None:
                result=self.pending;self.pending=None
                self.apply_verified(result,row["enabled"])
        definitions=self.def_poll.take()
        if definitions is not None and definitions[0] and self.definitions.get()!=definitions[1]:self.definitions.set(definitions[1])
        if now>=self.next_poll and self.poll.request(auto_updates.snapshot):self.next_poll=now+5
        if now>=self.next_defs and self.def_poll.request(auto_updates.definition_status):self.next_defs=now+60

    def handle(self,result):
        """Handle ('auto_update', result) on main Tk thread."""
        self.pending=result;self.poll.invalidate();self.next_poll=0.

    def apply_verified(self,result,enabled):
        release=result.get("release")
        app=self.app
        if not enabled or not self.enabled.get() or not release or not release.get("available") or app.update_running or app.install_request or app.staged_installer:
            return
        if app.release and app.release.get("version_code",0)>release["version_code"]:
            return
        # The result came directly from the signed check in this process, not
        # the cached on-disk display record. Existing install consent still required.
        app.release=release
        app.update_status.set(f"Version {release['version']} available · Publisher signature verified")
        if app.page=="Updates":
            app.refresh_update_controls()
