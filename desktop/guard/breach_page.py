"""Desktop password breach page; credentials are never attached to app history."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import ttk
import webbrowser
from . import breach


def page(app):
    panel = app.card("Password exposure check",
        "Check one password against Have I Been Pwned's public Pwned Passwords corpus.")
    app.label(panel,"PASSWORD · FIELD IS MASKED",9,bold=True).pack(anchor="w",pady=(14,4))
    entry = app.breach_entry = ttk.Entry(panel,show="*",width=60,exportselection=False)
    entry.pack(fill="x",pady=(0,8))
    # No StringVar holding the input or keystroke callbacks; no clipboard reads,
    # automatic search, or revealing the password on screen.
    result = app.breach_result = tk.StringVar(value="Enter a password and choose Check exposure.")
    completed = queue.Queue(maxsize=1)
    pending = False
    discarded = False
    clear_requested = False
    poll_id = None
    actions = app.frame(panel);actions.pack(fill="x")
    def clear():
        nonlocal clear_requested
        entry.delete(0,"end")
        clear_requested = pending
        result.set("Input cleared. An already-started request may finish; its result will not be displayed."
                   if pending else "Input and result cleared.")
    def finish():
        nonlocal pending,poll_id
        poll_id=None
        if app.closed or app.page!="Breach" or not panel.winfo_exists():
            return
        try:
            text=completed.get_nowait()
        except queue.Empty:
            poll_id=panel.after(100,finish)
            return
        pending=False
        check.configure(state="normal")
        result.set("Input and result cleared." if clear_requested else text)
    def start():
        nonlocal pending,clear_requested,poll_id
        if pending or discarded:return
        password=entry.get()
        entry.delete(0,"end")
        try:
            prefix,suffix=breach.password_parts(password)
        except breach.BreachError as exc:
            result.set(str(exc))
            return
        finally:
            del password
        pending=True;clear_requested=False
        check.configure(state="disabled")
        result.set("Checking exposure online… password field cleared.")
        # Hashing happened locally before spawning the worker. The worker holds
        # only the prefix and local suffix long enough to finish the check.
        def work():
            try:
                text=breach.result_text(breach.CLIENT.lookup(prefix,suffix))
            except breach.BreachError as exc:
                text=str(exc)
            except Exception:
                text="Password check unavailable. No result established."
            completed.put(text)
        threading.Thread(target=work,daemon=True).start()
        poll_id=panel.after(100,finish)
    def destroy(event):
        nonlocal discarded,poll_id
        if event.widget is panel:
            discarded=True
            if poll_id is not None:
                try:panel.after_cancel(poll_id)
                except tk.TclError:pass
                poll_id=None
            try:result.set("")
            except tk.TclError:pass
            try: entry.delete(0,"end")
            except tk.TclError: pass
            # Any in-flight worker is bounded; its result is not persisted.
    panel.bind("<Destroy>",destroy,add="+")
    check = app.breach_check_button = ttk.Button(actions,text="Check exposure",style="Accent.TButton",command=start)
    check.pack(side="left",padx=(0,8))
    app.breach_clear_button=ttk.Button(actions,text="Clear",command=clear)
    app.breach_clear_button.pack(side="left")
    app.label(panel,textvariable=result,wraplength=730,justify="left").pack(anchor="w",fill="x",pady=(14,8))
    app.label(panel,"Privacy: only a five-character SHA-1 prefix is sent over HTTPS with padded results. The actual password and full hash stay local; the provider sees the prefix, IP address and request timing. Guard saves no input or result history.",9,wraplength=730,justify="left").pack(fill="x")
    account = app.card("Email and account breach search",
        "Account breach searches require an authenticated Have I Been Pwned API plan for an in-app lookup. Guard does not have a shared API key. Use the provider's official free email search in your browser.")
    app.label(account,"The browser opens the official site only. Enter your own email there if you choose; Guard sends no email or account identifier and cannot see the result. Exposure means an identifier appeared in a known breach, not proof someone accessed your account.",9,wraplength=730,justify="left").pack(fill="x",pady=(9,5))
    def open_official(url):
        try:
            if not webbrowser.open(url):result.set("Could not open the browser. Visit the official Have I Been Pwned website manually.")
        except (OSError,webbrowser.Error):result.set("Could not open the browser. Visit the official Have I Been Pwned website manually.")
    app.breach_account_button=ttk.Button(account,text="Open Have I Been Pwned",command=lambda:open_official(breach.ACCOUNT_CHECK_URL))
    app.breach_account_button.pack(anchor="w",pady=(6,0))
    ttk.Button(account,text="Read privacy and API documentation",command=lambda:open_official(breach.DOCS_URL)).pack(anchor="w",pady=(6,0))
    entry.focus_set()
