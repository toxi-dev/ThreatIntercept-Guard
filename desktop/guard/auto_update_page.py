"""Small GUI integration controller; all network work lives in auto_updates."""
from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import ttk
from . import auto_updates


class Controller:
    """Instantiate once per app after its queue is initialized."""
    def __init__(self, app):
        self.app=app
        row=auto_updates.snapshot()
        self.enabled=tk.BooleanVar(value=row["enabled"])
        self.status=tk.StringVar(value=auto_updates.status_text(row))
        self.definitions=tk.StringVar(value=auto_updates.definition_status())
        self.stop=threading.Event()
        self.wake=threading.Event()
        self.next_poll=0.
        self.next_defs=0.
        self.root=app.root
        self.root.bind("<Destroy>",self._destroy,add="+")
        self.thread=threading.Thread(target=auto_updates.worker,args=(self.stop,self._post,self.wake),daemon=True)
        self.thread.start()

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
        self.next_poll=time.monotonic()+5

    def controls(self,panel):
        """Add to existing application updates card, no navigation changes."""
        ttk.Checkbutton(panel,text="Automatically check for app updates",variable=self.enabled,command=self.toggle).pack(anchor="w",pady=(7,2))
        self.app.label(panel,"Optional signed release-channel checks every six hours while Guard is open or background protection runs. No automatic download or installation.",9,wraplength=730,justify="left").pack(fill="x",pady=(2,2))
        self.app.label(panel,textvariable=self.status,wraplength=730,justify="left").pack(fill="x",pady=(3,5))

    def definition_label(self,panel):
        self.app.label(panel,textvariable=self.definitions,wraplength=730,justify="left").pack(fill="x",pady=(5,3))

    def tick(self):
        """Call inside main Tk queue drain; disk reads throttled."""
        if self.stop.is_set():return
        now=time.monotonic()
        if now>=self.next_poll:
            row=auto_updates.snapshot()
            self.enabled.set(row["enabled"])
            self.status.set(auto_updates.status_text(row))
            self.next_poll=now+5
        if now>=self.next_defs:
            self.definitions.set(auto_updates.definition_status())
            self.next_defs=now+60

    def handle(self,result):
        """Handle ('auto_update', result) on main Tk thread."""
        row=auto_updates.snapshot()  # Ignore stale events after user opt-out.
        self.status.set(auto_updates.status_text(row))
        release=result.get("release")
        app=self.app
        if not row.get("enabled") or not release or not release.get("available") or app.update_running or app.install_request or app.staged_installer:
            return
        if app.release and app.release.get("version_code",0)>release["version_code"]:
            return
        # The result came directly from the signed check in this process, not
        # the cached on-disk display record. Existing install consent still required.
        app.release=release
        app.update_status.set(f"Version {release['version']} available · Publisher signature verified")
        if app.page=="Updates":
            app.show("Updates")
