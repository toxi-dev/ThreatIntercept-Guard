"""Opt-in continuous inspection of accessible local volumes or personal folders.
Polling, not kernel hooks, execution blocking or a stealth background service."""
from __future__ import annotations
import dataclasses, os, stat, threading, time, subprocess, json, collections, re, hashlib
from pathlib import Path
from . import core, intel
MAX_TRACKED=30000
MAX_CHECKS_PER_CYCLE=12
MAX_ALERTS=200
MIN_INTERVAL=3.0
DEVICE_CACHE=100000
DEVICE_ENTRY_BUDGET=2048
DEVICE_CHECK_BUDGET=48
DEVICE_TIME_BUDGET=2.0
DEVICE_DEPTH=96

@dataclasses.dataclass(frozen=True)
class Policy:
    roots:tuple[Path,...]
    confirmed:str='notify' # notify | quarantine | purge
    isolate_review:bool=False
    native_notifications:bool=True
    interval:float=4.0
    scope:str='folders' # folders | device

def validate_policy(policy):
    if policy.confirmed not in ('notify','quarantine','purge') or type(policy.isolate_review) is not bool or type(policy.native_notifications) is not bool:raise ValueError('Invalid monitoring policy')
    if policy.scope not in ('folders','device') or not MIN_INTERVAL<=policy.interval<=60:raise ValueError('Invalid monitoring scope or interval')
    if core.elevated() and (policy.confirmed!='notify' or policy.isolate_review):raise ValueError('Automatic remediation disabled in elevated sessions')
    if policy.scope=='device':
        if policy.roots:raise ValueError('Whole-device monitoring discovers local volumes automatically')
        return policy
    if not 1<=len(policy.roots)<=8:raise ValueError('Select 1–8 personal folders')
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
    roots=policy.roots if policy.scope=='folders' else tuple(Path.home()/name for name in ('Downloads','Desktop','Documents'))
    if core.is_harmless_test(item):return 'Harmless EICAR test: notification only',None
    if item.status=='detected' and item.confirmed and policy.confirmed in ('quarantine','purge'):
        info=core.quarantine(item,approved_roots=roots)
        if policy.confirmed=='purge':
            try:return 'Confirmed payload permanently deleted',core.purge(info['id'])
            except (OSError,ValueError) as e:return 'Confirmed payload isolated; purge failed, held for review: '+str(e),info
        return 'Confirmed payload isolated',info
    if policy.isolate_review and core.review_candidate(item):
        return 'Unconfirmed: temporarily isolated for user review',core.quarantine(item,allow_review=True,approved_roots=roots)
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
                self.report_detection(item)
        warnings=[]
        if capped:warnings.append('Folder entry cap reached; select smaller folders for complete monitoring.')
        if not engine.version:warnings.append('Broad malware engine unavailable; hash and bounded static inspection only.')
        if self.error_count or self.scan_issues or self.skipped:warnings.append('Some items are excluded or could not be fully inspected.')
        self.issue=' '.join(warnings)
        # Includes unstable files waiting for their second observation, not just
        # queued work. Never count them as covered before the scan completes.
        awaiting=sum(self.done.get(p)!=stamp for p,stamp in seen.items())
        self.event('status',{'tracked':len(seen),'pending':awaiting,'scanned':self.scanned,'alerts':self.alerts,'errors':self.error_count+self.scan_issues,'skipped':self.skipped,'engine':engine.name,'version':engine.version,'warning':self.issue,'time':time.monotonic()})
    def report_detection(self,item):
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
    def run(self):
        try:
            engine=self.engine_factory()
            self.last_engine=engine.name;self.event('running',{'engine':engine.name,'version':engine.version,'scope':self.policy.scope})
            while not self.cancel.is_set():
                self.cycle(engine)
                self.cancel.wait(self.policy.interval)
        except core.Cancelled:pass
        except Exception as e:self.event('error',{'detail':'Monitoring stopped: '+type(e).__name__+': '+str(e)})
        finally:
            self.cleanup()
            self.event('stopped',{'scanned':self.scanned,'alerts':self.alerts})
    def cleanup(self):pass


# Only ordinary local on-disk filesystems. Exclude network, pseudo, FUSE
# network and sandbox mount types by default; unrecognized mounts are not read.
LOCAL_FILESYSTEMS=frozenset("ext2 ext3 ext4 xfs btrfs ntfs ntfs3 fuseblk vfat msdos exfat f2fs zfs ufs bcachefs reiserfs hfs hfsplus iso9660 udf nilfs2 jfs".split())
VIRTUAL_ROOTS=tuple(Path(x) for x in ('/proc','/sys','/dev','/run'))

@dataclasses.dataclass(frozen=True)
class DeviceScope:
    roots:tuple[Path,...]
    mounts:frozenset[Path]

def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})",lambda m:chr(int(m.group(1),8)),value)

def linux_scope(lines):
    """Parse Linux mountinfo without probing any unrecognized/network mount."""
    mounts={}
    for line in lines:
        left,sep,right=line.partition(' - ')
        if not sep:continue
        fields=left.split();rest=right.split()
        if len(fields)<6 or len(rest)<3:continue
        path=Path(unescape_mount(fields[4]))
        if not path.is_absolute():continue
        mounts[path]=(fields[2],unescape_mount(fields[3]),rest[0])
    roots=[];seen=set()
    # Parent roots first, skip identical bind aliases but keep distinct local
    # subvolumes/partition roots. A nested mount is traversed only separately.
    for path,identity in sorted(mounts.items(),key=lambda i:(len(i[0].parts),str(i[0]))):
        dev,subroot,kind=identity
        if any(core.is_under(path,virtual) for virtual in VIRTUAL_ROOTS[:3]):continue
        if path==Path('/run') or (core.is_under(path,Path('/run')) and not core.is_under(path,Path('/run/media'))):continue
        if kind not in LOCAL_FILESYSTEMS and not (kind=='overlay' and path==Path('/')) and not (kind=='tmpfs' and path in (Path('/tmp'),Path('/var/tmp'))):continue
        if (dev,subroot) in seen:continue
        roots.append(path);seen.add((dev,subroot))
    return DeviceScope(tuple(roots),frozenset(mounts))

def discover_device_scope():
    if os.name=='nt':
        # No mapped network, UNC or optical drives. Windows root discovery
        # refreshes each cycle to include newly attached readable local volumes.
        roots=tuple(core.full_roots())
        return DeviceScope(roots,frozenset(roots))
    with open('/proc/self/mountinfo',encoding='utf-8',errors='surrogateescape') as stream:
        return linux_scope(stream)

def device_walk(root,scope,cancel):
    """Incremental bounded-depth DFS. Keep one iterator per depth, not a file list."""
    root=core.abs_path(root)
    try:
        for parent in (root,*root.parents):
            st=parent.lstat()
            if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError('Linked device root')
        dev=root.lstat().st_dev
    except (OSError,ValueError):
        yield 'error',root,None;return

    def visit(path,depth):
        core.check_cancel(cancel)
        if core.is_under(path,core.STATE) or (path!=root and path in scope.mounts):
            yield 'skip',path,None;return
        if os.name!='nt' and any(core.is_under(path,v) and not core.is_under(root,v) for v in VIRTUAL_ROOTS):
            yield 'skip',path,None;return
        try:st=path.lstat()
        except OSError:
            yield 'error',path,None;return
        # Exclude placeholders which could fetch cloud data on open.
        if core.reparse(st) or st.st_dev!=dev or getattr(st,'st_file_attributes',0)&(0x1000|0x40000|0x400000):
            yield 'skip',path,None;return
        if stat.S_ISREG(st.st_mode):
            yield 'file',path,core.identity(st);return
        if not stat.S_ISDIR(st.st_mode) or depth>=DEVICE_DEPTH:
            yield 'skip',path,None;return
        yield 'dir',path,None
        try:
            if os.name!='nt':
                with core.pin_parents(path) as parent:
                    fd=os.open(path.name if path.name else path.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
                    try:
                        opened=os.fstat(fd)
                        if (opened.st_dev,opened.st_ino)!=(st.st_dev,st.st_ino):raise ValueError("Directory changed")
                        with os.scandir(fd) as entries:
                            for entry in entries:
                                core.check_cancel(cancel)
                                yield from visit(path/entry.name,depth+1)
                    finally:os.close(fd)
            else:
                with core.pin_parents(path):
                    current=path.lstat()
                    if core.reparse(current) or (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):raise ValueError("Directory changed")
                    with os.scandir(path) as entries:
                        for entry in entries:
                            core.check_cancel(cancel)
                            yield from visit(path/entry.name,depth+1)
        except (OSError,ValueError):yield 'error',path,None
    yield from visit(root,0)

class DeviceMonitor(FolderMonitor):
    """Cycle through all accessible local volumes without a permanent entry cutoff.

    Recent personal-folder checks are interleaved with the broad sweep. A bounded
    in-memory identity cache avoids common repeats; eviction only causes rescan,
    never a skip. The app does not promise immediate detection between visits.
    """
    def __init__(self,policy,emit,cancel=None,engine_factory=core.choose_engine,notifier=notify_native,alert_writer=record_alert,scope_factory=discover_device_scope):
        super().__init__(policy,emit,cancel,engine_factory,notifier,alert_writer)
        if policy.scope!='device':raise ValueError('Expected whole-device monitoring scope')
        self.scope_factory=scope_factory;self.scope=None;self.sweep=None;self.priority=None
        self.cache=collections.OrderedDict();self.sweeps=0;self.visited=0;self.evictions=0;self.complete=False
    def _walk_roots(self,roots):
        for root in roots:yield from device_walk(root,self.scope,self.cancel)
    def _start_sweep(self,scope=None):
        self.scope=scope if scope is not None else self.scope_factory()
        if not self.scope.roots:raise ValueError('No eligible mounted local volumes; no files scanned')
        self.visited=0;self.skipped=0;self.error_count=0;self.scan_issues=0;self.complete=False
        self.sweep=self._walk_roots(self.scope.roots)
        if self.priority is not None:self.priority.close();self.priority=None
    def _priority_roots(self):
        # No symlink traversal or unknown/network-mounted personal folders.
        roots=[]
        for path in (Path.home()/x for x in ('Downloads','Desktop','Documents')):
            containing=[m for m in self.scope.mounts if core.is_under(path,m)]
            nearest=max(containing,key=lambda p:len(p.parts),default=None)
            if nearest not in self.scope.roots:continue
            try:
                st=path.lstat()
                if stat.S_ISDIR(st.st_mode) and not core.reparse(st):roots.append(path)
            except OSError:pass
        return roots
    def _inspect(self,path,stamp,engine,db):
        key=hashlib.blake2b(os.fsencode(str(path)),digest_size=16).digest()
        if self.cache.get(key)==stamp:
            self.cache.move_to_end(key);return False
        # Inspect_file opens safely and verifies identity before/after streaming;
        # files changing during inspection get an incomplete result, never a clean verdict.
        try:
            now=path.lstat()
            if core.reparse(now) or core.identity(now)!=stamp or getattr(now,'st_file_attributes',0)&(0x1000|0x40000|0x400000):
                self.scan_issues+=1;return False
        except OSError:
            self.scan_issues+=1;return False
        item=core.inspect_file(path,engine,self.cancel,False,db)
        self.scanned+=1
        if item.status in ('incomplete','errors','skipped'):self.scan_issues+=1
        else:
            self.cache[key]=stamp;self.cache.move_to_end(key)
            if len(self.cache)>DEVICE_CACHE:self.cache.popitem(last=False);self.evictions+=1
        self.report_detection(item)
        return True
    def _consume(self,stream,entries,checks,deadline,engine,db,main):
        for _ in range(entries):
            core.check_cancel(self.cancel)
            if checks<=0 or time.monotonic()>=deadline:return False
            try:kind,path,stamp=next(stream)
            except StopIteration:return True
            if main:self.visited+=1
            if kind=='skip':self.skipped+=1
            elif kind=='error':self.error_count+=1
            elif kind=='file' and self._inspect(path,stamp,engine,db):checks-=1
        return False
    def cycle(self,engine):
        current=self.scope_factory()
        if self.sweep is None:self._start_sweep(current)
        elif current!=self.scope:
            # Never keep traversing a stale mount plan after attach/detach.
            # Keep stable metadata cache so a rewalk reaches new work quickly.
            self.cleanup();self._start_sweep(current)
        with intel.snapshot() as db:
            revision=tuple(db.execute("SELECT name,source_sha256 FROM sources ORDER BY name")) if db is not None else ()
            if self.feed_revision is not None and revision!=self.feed_revision:
                self.cache.clear()
                self.cleanup();self._start_sweep(current)
            self.feed_revision=revision
            # Reserve time/entries for broad device coverage even with a busy downloads folder.
            begin=time.monotonic()
            if self.priority is None:self.priority=self._walk_roots(self._priority_roots())
            if self._consume(self.priority,DEVICE_ENTRY_BUDGET//4,max(1,DEVICE_CHECK_BUDGET//4),begin+DEVICE_TIME_BUDGET/4,engine,db,False):self.priority=None
            deadline=max(begin+DEVICE_TIME_BUDGET,time.monotonic()+DEVICE_TIME_BUDGET/2)
            if self._consume(self.sweep,DEVICE_ENTRY_BUDGET,max(1,DEVICE_CHECK_BUDGET),deadline,engine,db,True):
                self.sweep=None;self.sweeps+=1;self.complete=True
        warnings=["Polling, not instant execution blocking."]
        if not engine.version:warnings.append("Broad malware engine unavailable; hash and bounded static inspection only.")
        if self.error_count or self.scan_issues or self.skipped:warnings.append("Some items are excluded or could not be fully inspected.")
        self.issue=' '.join(warnings)
        self.event('status',{'scope':'device','volumes':len(self.scope.roots),'sweeps':self.sweeps,'visited':self.visited,'cache_evictions':self.evictions,'tracked':len(self.cache),'pending':0 if self.complete else 1,'scanned':self.scanned,'alerts':self.alerts,'errors':self.error_count+self.scan_issues,'skipped':self.skipped,'engine':engine.name,'version':engine.version,'warning':self.issue,'time':time.monotonic()})
    def cleanup(self):
        for stream in (self.sweep,self.priority):
            if stream is not None:stream.close()
        self.sweep=None;self.priority=None
