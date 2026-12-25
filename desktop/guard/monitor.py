"""Opt-in bounded folder monitoring. Polls local filesystem metadata and scans stable changes.
Not a kernel hook, process blocking, OS-wide protection, or stealth background service."""
from __future__ import annotations
import dataclasses, os, stat, threading, time, subprocess, json, collections
from pathlib import Path
from . import core, intel
MAX_TRACKED=30000
MAX_CHECKS_PER_CYCLE=12
MAX_ALERTS=200
MIN_INTERVAL=3.0

@dataclasses.dataclass(frozen=True)
class Policy:
    roots:tuple[Path,...]
    confirmed:str='notify' # notify | quarantine | purge
    isolate_review:bool=False
    native_notifications:bool=True
    interval:float=4.0

def validate_policy(policy):
    if policy.confirmed not in ('notify','quarantine','purge') or type(policy.isolate_review) is not bool or type(policy.native_notifications) is not bool:raise ValueError('Invalid monitoring policy')
    if not MIN_INTERVAL<=policy.interval<=60 or not 1<=len(policy.roots)<=8:raise ValueError('Select 1–8 folders; poll interval must be 3–60 seconds')
    known=[core.abs_path(Path.home()/name) for name in ('Downloads','Desktop','Documents')]
    roots=[]
    for r in policy.roots:
        p=core.abs_path(r)
        if not any(core.is_under(p,h) for h in known):raise ValueError('Select a folder under your Downloads, Desktop or Documents')
        for a in (p,*p.parents):
            st=a.lstat()
            if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError('Monitored root has linked or non-directory ancestor')
        if os.name=='nt':
            import ctypes
            if str(p).startswith('\\\\') or ctypes.windll.kernel32.GetDriveTypeW(p.anchor)!=3:raise ValueError('Monitoring is restricted to fixed local drives')
        if any(core.is_under(p,q) or core.is_under(q,p) for q in roots):raise ValueError('Choose distinct, non-overlapping monitored folders')
        if core.is_under(core.STATE,p) or core.is_under(p,core.STATE):raise ValueError('Guard private storage cannot be monitored')
        roots.append(p)
    if core.elevated() and (policy.confirmed!='notify' or policy.isolate_review):raise ValueError('Automatic remediation disabled in elevated sessions')
    return dataclasses.replace(policy,roots=tuple(roots))

def native_route():
    if os.name=='nt':
        p=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
        return str(p) if p.is_file() else ''
    for p in (Path('/usr/bin/notify-send'),Path('/usr/local/bin/notify-send')):
        if p.is_file() and os.access(p,os.X_OK):return str(p)
    return ''

def notify_native(severity):
    """Fixed generic notification text; no attacker-controlled filenames or shell arguments."""
    exe=native_route()
    if not exe:return False
    title='ThreatIntercept Guard'
    message='A confirmed detection was reported. Open Guard and review alerts.' if severity=='detected' else 'A file needs review. Open Guard and inspect alerts.'
    try:
        if os.name=='nt':
            # Native Windows Forms balloon. Delivery depends on Windows notification settings.
            script="Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $n=New-Object Windows.Forms.NotifyIcon; $n.Icon=[Drawing.SystemIcons]::Shield; $n.Visible=$true; $n.BalloonTipTitle='ThreatIntercept Guard'; $n.BalloonTipText='"+message+"'; $n.BalloonTipIcon=[Windows.Forms.ToolTipIcon]::Warning; $n.ShowBalloonTip(4000); Start-Sleep -Seconds 4; $n.Dispose()"
            args=[exe,'-NoProfile','-NonInteractive','-Command',script]
        else:args=[exe,'--app-name=ThreatIntercept Guard','--urgency=critical',title,message]
        r=subprocess.run(args,capture_output=True,timeout=8,creationflags=core.process_flags())
        return r.returncode==0
    except (OSError,ValueError,subprocess.SubprocessError):return False

def alerts_path():return core.STATE/'monitor-alerts.json'
def read_alerts():
    p=alerts_path()
    try:
        f,s=core.regular_open(p)
        with f:
            if s.st_size>2*1024*1024:raise ValueError('Alert history too large')
            data=json.load(f)
        return [r for r in data if isinstance(r,dict)][-MAX_ALERTS:] if isinstance(data,list) else []
    except (OSError,ValueError):return []
def record_alert(alert):
    core.ensure_private_dir(core.STATE)
    core.atomic_json(alerts_path(),(read_alerts()+[alert])[-MAX_ALERTS:])

def remediate(item,policy):
    if core.is_harmless_test(item):return 'Harmless EICAR test: notification only',None
    if item.status=='detected' and item.confirmed and policy.confirmed in ('quarantine','purge'):
        info=core.quarantine(item,approved_roots=policy.roots)
        if policy.confirmed=='purge':
            try:return 'Confirmed payload permanently deleted',core.purge(info['id'])
            except (OSError,ValueError) as e:return 'Confirmed payload isolated; purge failed, held for review: '+str(e),info
        return 'Confirmed payload isolated',info
    if policy.isolate_review and core.review_candidate(item):
        return 'Unconfirmed: temporarily isolated for user review',core.quarantine(item,allow_review=True,approved_roots=policy.roots)
    return 'Notification only; file unchanged',None

class FolderMonitor:
    def __init__(self,policy,emit,cancel=None,engine_factory=core.choose_engine,notifier=notify_native,alert_writer=record_alert):
        self.policy=validate_policy(policy);self.emit=emit;self.cancel=cancel or threading.Event();self.engine_factory=engine_factory;self.notifier=notifier;self.alert_writer=alert_writer
        self.observed={};self.done={};self.pending=collections.OrderedDict();self.scanned=0;self.alerts=0;self.last_notify=0.0;self.last_engine='Not checked';self.issue='';self.error_count=0;self.skipped=0;self.scan_issues=0;self.feed_revision=None
    def event(self,kind,data):self.emit(kind,data)
    def enumerate(self):
        """Bound the traversal including directories, and refuse links/other volumes."""
        seen={};errors=0;skips=0;visited=0;capped=False
        for root in self.policy.roots:
            try:
                for p in (root,*root.parents):
                    st=p.lstat()
                    if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError('Changed monitor root')
                dev=root.lstat().st_dev
            except (OSError,ValueError):errors+=1;continue
            stack=[root]
            while stack:
                core.check_cancel(self.cancel);p=stack.pop();visited+=1
                if visited>MAX_TRACKED:capped=True;break
                if core.is_under(p,core.STATE):skips+=1;continue
                try:
                    st=p.lstat()
                    if core.reparse(st) or st.st_dev!=dev:skips+=1;continue
                    if stat.S_ISREG(st.st_mode):seen[p]=core.identity(st)
                    elif stat.S_ISDIR(st.st_mode):
                        with os.scandir(p) as it:
                            for entry in it:
                                core.check_cancel(self.cancel)
                                if visited+len(stack)>=MAX_TRACKED:capped=True;break
                                stack.append(Path(entry.path))
                    else:skips+=1
                except OSError:errors+=1
            if capped:break
        return seen,errors,skips,capped
    def cycle(self,engine):
        seen,self.error_count,self.skipped,capped=self.enumerate()
        # Invalidate cached inspections when local indicators change. An unchanged
        # file can become a review candidate after newly imported intelligence.
        with intel.snapshot() as db:
            revision=tuple(db.execute("SELECT name,source_sha256 FROM sources ORDER BY name")) if db is not None else ()
        if self.feed_revision is not None and revision!=self.feed_revision:
            self.done.clear();self.pending.clear();self.scan_issues=0
        self.feed_revision=revision
        # Two complete observation passes with unchanged metadata before a scan.
        for p,stamp in seen.items():
            if self.done.get(p)==stamp:continue
            if self.observed.get(p)==stamp:
                if p not in self.pending:
                    self.pending[p]=stamp
                    if p in self.done:self.pending.move_to_end(p,last=False)
            else:self.pending.pop(p,None)
        for p in list(self.pending):
            if p not in seen or seen[p]!=self.pending[p]:self.pending.pop(p,None)
        self.observed=seen
        # Keep maps bounded, remove deleted items even if pending.
        self.done={p:s for p,s in self.done.items() if p in seen}
        with intel.snapshot() as db:
            for _ in range(min(MAX_CHECKS_PER_CYCLE,len(self.pending))):
                core.check_cancel(self.cancel)
                p,stamp=self.pending.popitem(last=False)
                try:
                    if core.identity(p.lstat())!=stamp:continue
                except OSError:continue
                item=core.inspect_file(p,engine,self.cancel,False,db)
                self.scanned+=1
                if item.status in ('incomplete','errors','skipped'):
                    self.scan_issues+=1
                    # No busy-loop retry until the file changes or monitoring is restarted.
                self.done[p]=stamp
                if item.status in ('detected','review'):
                    self.alerts+=1
                    try:action,info=remediate(item,self.policy)
                    except (OSError,ValueError) as e:action='Isolation refused; file left unchanged: '+str(e);info=None
                    alert={'time':core.now(),'status':item.status,'path':core.safe_display(item.path),'engine':item.engine,'signature':core.safe_display(item.signature),'evidence':[core.safe_display(x)[:240] for x in item.evidence[:8]],'action':action,'quarantine_id':info.get('id') if info else None}
                    try:self.alert_writer(alert)
                    except (OSError,ValueError):alert['action']+='; local alert history could not be saved'
                    self.event('alert',alert)
                    if self.policy.native_notifications and time.monotonic()-self.last_notify>=15:
                        self.last_notify=time.monotonic()
                        # Send through OS route without blocking scanning. A failed/suppressed native alert still appears in Guard.
                        def send(severity=item.status):
                            ok=self.notifier(severity);self.event('notification',{'requested':ok,'detail':'Native notification requested; OS settings may suppress it.' if ok else 'Native notification unavailable; in-app alert retained.'})
                        threading.Thread(target=send,daemon=True).start()
        warnings=[]
        if capped:warnings.append('Folder entry cap reached; select smaller folders for complete monitoring.')
        if not engine.version:warnings.append('Broad malware engine unavailable; hash and bounded static inspection only.')
        if self.error_count or self.scan_issues or self.skipped:warnings.append('Some items are excluded or could not be fully inspected.')
        self.issue=' '.join(warnings)
        # Includes unstable files waiting for their second observation, not just
        # queued work. Never count them as covered before the scan completes.
        awaiting=sum(self.done.get(p)!=stamp for p,stamp in seen.items())
        self.event('status',{'tracked':len(seen),'pending':awaiting,'scanned':self.scanned,'alerts':self.alerts,'errors':self.error_count+self.scan_issues,'skipped':self.skipped,'engine':engine.name,'version':engine.version,'warning':self.issue,'time':time.monotonic()})
    def run(self):
        try:
            engine=self.engine_factory()
            self.last_engine=engine.name;self.event('running',{'engine':engine.name,'version':engine.version})
            while not self.cancel.is_set():
                self.cycle(engine)
                self.cancel.wait(self.policy.interval)
        except core.Cancelled:pass
        except Exception as e:self.event('error',{'detail':'Monitoring stopped: '+type(e).__name__+': '+str(e)})
        finally:self.event('stopped',{'scanned':self.scanned,'alerts':self.alerts})
