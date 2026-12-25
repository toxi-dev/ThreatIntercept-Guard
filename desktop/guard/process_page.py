"""Process activity GUI entry. Page data remains in memory; no background upload."""
from __future__ import annotations
import queue, threading, time, tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
from . import core, process_activity as pa

class Session:
    def __init__(self):
        self.current=None
        self.previous=None
        self.changes={}
        self.result=None
        self.result_row=None
        self.busy=False
        self.mailbox=queue.Queue(maxsize=1)
        self.cancel=threading.Event()
        self.view=None
        self.last=0.
        self.note='No process snapshot yet. Select Refresh.'
    def request(self,kind,func):
        if self.busy:return False
        self.busy=True;self.cancel=threading.Event()
        def run():
            try:self.mailbox.put((kind,func(),None))
            except core.Cancelled:self.mailbox.put((kind,None,'Inspection cancelled.'))
            except Exception as e:self.mailbox.put((kind,None,'Unable to read local process information: '+type(e).__name__))
        threading.Thread(target=run,daemon=True,name='guard-process-observation').start()
        return True

def _mib(n):
    return '—' if n is None else f'{n/1024**2:,.1f}'

def show(app):
    """Call as GuardApp.page_processes. Does not require changes to app queue."""
    from . import gui
    if not hasattr(app,'_process_session'):app._process_session=Session()
    session=app._process_session
    View(app,session,gui)

class View:
    def __init__(self,app,session,theme):
        self.app=app;self.s=session;self.theme=theme;session.view=self
        self.panel=app.card('Process activity','Observe accessible running processes and compare successive samples. Inspect a selected executable locally; no command lines, passwords, memory contents, traffic or telemetry are collected.')
        self.filter=tk.StringVar();self.selected_key=None
        self.auto=tk.BooleanVar(value=False)
        self.status=tk.StringVar(value=session.note)
        self.detail=tk.StringVar(value='Select a process for observed behaviour.')
        self.assessment=tk.StringVar(value='No executable assessment. Use Inspect selected file.')
        controls=app.frame(self.panel);controls.pack(fill='x',pady=(12,6))
        self.refresh=ttk.Button(controls,text='Refresh processes',style='Accent.TButton',command=self.refresh_rows);self.refresh.pack(side='left',padx=(0,8))
        ttk.Checkbutton(controls,text='Refresh every 5 seconds on this page',variable=self.auto).pack(side='left')
        ttk.Entry(self.panel,textvariable=self.filter).pack(fill='x',pady=(4,4))
        app.label(self.panel,'Filter by process name, PID or observation',9,theme.MUTED).pack(anchor='w')
        app.label(self.panel,textvariable=self.status,wraplength=730,justify='left').pack(anchor='w',pady=(7,5))
        self.table=app.table_frame(self.panel,('name','pid','cpu','ram','state'),height=9)
        for key,title,width,minimum in (('name','Process',180,125),('pid','PID',70,60),('cpu','CPU %¹',75,65),('ram','RAM MiB',90,75),('state','Observation',190,135)):
            self.table.heading(key,text=title);self.table.column(key,width=width,minwidth=minimum,stretch=key in ('name','state'))
        self.table.bind('<<TreeviewSelect>>',lambda _e:self.row_changed())
        self.filter.trace_add('write',lambda *_:self.populate())
        app.label(self.panel,'¹ CPU use between samples, as a percentage of one logical CPU. Can exceed 100%.',9,theme.MUTED,wraplength=730,justify='left').pack(anchor='w')
        c=app.card('Observed process details','These are measured metadata and contextual signals, not an assessment of intent. Publisher identity is not verified by this page.')
        app.label(c,textvariable=self.detail,wraplength=710,justify='left').pack(fill='x',pady=8)
        row=app.frame(c);row.pack(fill='x')
        self.inspect=ttk.Button(row,text='Inspect selected file',style='Accent.TButton',command=self.inspect_file,state='disabled');self.inspect.pack(side='left',padx=(0,6))
        self.cancel=ttk.Button(row,text='Cancel inspection',command=session.cancel.set,state='disabled');self.cancel.pack(side='left')
        c=app.card('Local executable assessment','Hashes the named file on disk and checks local reported hash indicators. When ready and idle, the local signature engine can additionally inspect bytes. Nothing is executed or uploaded; no process can be killed or removed by this page.')
        app.label(c,textvariable=self.assessment,wraplength=710,justify='left').pack(fill='x',pady=7)
        row=app.frame(c);row.pack(fill='x')
        self.scan=ttk.Button(row,text='Open file scan for quarantine review',command=self.open_scan,state='disabled');self.scan.pack(anchor='w',pady=(0,5))
        self.review=ttk.Button(row,text='Record reviewed hash locally',command=self.record_review,state='disabled');self.review.pack(anchor='w')
        app.label(c,'Stop the process normally before considering isolation. Only a fresh confirmed scan can authorize eligible quarantine. A local user review is not shared or used as automatic deletion authority.',9,theme.MUTED,wraplength=710,justify='left').pack(anchor='w',pady=(10,0))
        self.populate();self.sync()
        app.root.after(120,self.tick)
    def alive(self):
        return not self.app.closed and self.s.view is self and self.app.page=='Processes' and self.panel.winfo_exists()
    def selected(self):
        ids=self.table.selection()
        if ids and self.s.current:
            return next((r for r in self.s.current.rows if str(r.pid)==ids[0]),None)
        return None
    def populate(self):
        old_key=self.selected_key
        # preserve selection only if the PID/start identity is still unchanged
        rows=self.s.current.rows if self.s.current else ()
        term=self.filter.get().strip().casefold()
        for i in self.table.get_children():self.table.delete(i)
        for r in rows:
            change=self.s.changes.get(r.pid,{})
            info='; '.join(change.get('events',())) or 'Observed'
            if term and term not in (r.name+' '+str(r.pid)+' '+info).casefold():continue
            cpu=change.get('cpu_percent')
            self.table.insert('','end',iid=str(r.pid),values=(core.safe_display(r.name)[:180],r.pid,'—' if cpu is None else f'{cpu:.1f}',_mib(r.rss),info))
            if old_key and r.key==old_key:self.table.selection_set(str(r.pid))
        self.row_changed()
    def row_changed(self):
        r=self.selected()
        self.selected_key=r.key if r else None
        if r:
            change=self.s.changes.get(r.pid,{})
            cpu=change.get('cpu_percent');delta=change.get('rss_delta')
            label=(f'{core.safe_display(r.name)}  ·  PID {r.pid}  ·  parent PID {r.parent if r.parent is not None else "unknown"}\n'
                   +f'Executable: {core.safe_display(r.image or "unavailable")}\n'
                   +f'CPU: {"not sampled" if cpu is None else f"{cpu:.1f}% of one logical CPU"} · RAM: {_mib(r.rss)} MiB · RAM delta: {_mib(delta)} MiB')
            events=change.get('events')
            if events:label+='\n'+' • '.join(events)
            self.detail.set(label)
        else:self.detail.set('Select a process for observed behaviour.')
        self.sync()
    def sync(self):
        s=self.s;r=self.selected()
        self.refresh.configure(state='disabled' if s.busy else 'normal')
        self.inspect.configure(state='normal' if r and r.key and r.image and not s.busy else 'disabled')
        self.cancel.configure(state='normal' if s.busy else 'disabled',command=s.cancel.set)
        result=s.result
        assessed=bool(result and s.result_row and r and pa.same_image(s.result_row,r))
        self.scan.configure(state='normal' if assessed and result.digest and not s.busy else 'disabled')
        self.review.configure(state='normal' if assessed and result.digest and result.status!='Harmless test signature' and not s.busy else 'disabled')
        if assessed:
            self.assessment.set(f'{result.status}\nSHA-256: {result.digest or "unavailable"}\n'
                                +f'Engine: {core.safe_display(result.engine or "not run")} · signature: {core.safe_display(result.signature or "none")}\n'
                                +'\n'.join(core.safe_display(x) for x in result.evidence[:16]))
        else:self.assessment.set('No current executable assessment for the selected process.')
    def refresh_rows(self):
        if self.s.request('snapshot',pa.snapshot):
            self.status.set('Reading accessible process metadata…');self.sync()
    def inspect_file(self):
        r=self.selected()
        if not r or self.s.busy:return
        if self.app.scan_running or self.app.update_running:
            messagebox.showinfo('Guard','Finish the active Guard task first.',parent=self.app.root);return
        if not messagebox.askyesno('Local executable inspection','Inspect the file at the selected process path (up to 100 MiB)? A file on disk may differ from a loaded image or code executed in memory. Guard will not attach to or terminate the process.',parent=self.app.root):return
        # While whole-device monitoring is busy, avoid duplicate signature
        # engine work; exact local hashes/static evidence remain available.
        engine=self.app.engine if self.app.engine_available and not self.app.monitor_running else core.Engine()
        self.s.result=None;self.s.result_row=r
        if self.s.request('inspect',lambda:pa.inspect_image(r,engine,self.s.cancel)):
            self.status.set('Inspecting one executable locally…');self.sync()
    def open_scan(self):
        if not self.s.result_row or not self.s.result:return
        # A separate, fresh existing scan supports quarantine only after
        # ordinary eligibility and consent. The action below is read-only
        # (prefilling a scan path); it never claims the process has stopped.
        # Do not synchronously enumerate processes from the Tk event loop.
        r=self.s.result_row
        if not messagebox.askyesno('Open file scan','Close the process normally before considering isolation. Open a fresh custom scan for the previously inspected file? This only selects the scan target and never moves or deletes anything.',parent=self.app.root):return
        self.app.mode.set('custom');self.app.selected_roots=[Path(r.image)];self.app.show('Scan')
    def record_review(self):
        r=self.selected();result=self.s.result
        if not r or not result or not result.digest or not self.s.result_row or not pa.same_image(self.s.result_row,r):return
        try:from . import reviewed_intel
        except ImportError:
            messagebox.showinfo('Local review','Local review module not available in this build.',parent=self.app.root);return
        ans=messagebox.askyesnocancel('Record reviewed hash','Record a local user review for this exact SHA-256?\n\nYes: I personally reviewed and believe it is malicious.\nNo: I reviewed it and believe this is a false positive.\nCancel: do not record.\n\nThis stores only the reviewed hash and assessment locally. Not a trusted verdict; no upload or automatic removal.',parent=self.app.root)
        if ans is None:return
        try:
            reviewed_intel.review_digest(result.digest,verdict='malicious' if ans else 'false_positive',evidence='process_observation',confirmed=True)
            self.status.set('Reviewed hash saved locally. No upload or file action.')
        except Exception as e:messagebox.showerror('Review','Could not save local review: '+type(e).__name__,parent=self.app.root)
    def tick(self):
        if not self.alive():return
        s=self.s
        try:
            kind,value,error=s.mailbox.get_nowait();s.busy=False;s.last=time.monotonic()
            if error:s.note=error
            elif kind=='snapshot':
                previous=s.current;s.previous=previous;s.current=value;s.changes=pa.observations(value,previous)
                # Reuse of PID alone cannot prove same executable. Inspection
                # result remains a previous selected-path measurement only.
                unavailable=sum(r.image is None or r.start is None for r in value.rows)
                s.note=f'{len(value.rows)} process(es) observed · {unavailable} with missing identity/path · {value.failures} inaccessible or changed during sampling'+(' · capped snapshot' if value.truncated else '')+'.'
                self.populate()
            elif kind=='inspect':
                s.result=value;s.note='Selected executable assessment finished. See evidence below.'
            self.status.set(s.note);self.sync()
        except queue.Empty:pass
        if self.auto.get() and not s.busy and time.monotonic()-s.last>=5:self.refresh_rows()
        self.app.root.after(120,self.tick)
