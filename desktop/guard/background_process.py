"""Opt-in, sparse process observation inside the existing protection worker.

No new service/thread, persistence, uploaded telemetry, process termination,
memory/command-line inspection, or automatic isolation. The file watcher
continues its normal signature sweep; this layer reports selected new images.
"""
from __future__ import annotations
import collections, hashlib, os, stat, time
from pathlib import Path
from . import core, intel, process_activity as pa

INTERVAL=30.
SNAPSHOT_LIMIT=512
SNAPSHOT_SECONDS=4.
QUERY_SECONDS=3.
HASH_BYTES=4*1024*1024
HASH_SECONDS=1.5
DAEMON_BYTES=1024*1024
DAEMON_SECONDS=2.
QUEUE_LIMIT=48
CACHE_LIMIT=256
MAX_CANDIDATE_PRECHECKS=8

class _DeadlineCancel:
    def __init__(self,parent,seconds):self.parent=parent;self.end=time.monotonic()+seconds
    def is_set(self):return self.parent.is_set() or time.monotonic()>=self.end

class _BoundedImage:
    # The resident daemon's streaming interface only needs seek(0)/read.
    # Do not let a growing file exceed the confirmed initial byte count.
    def __init__(self,file,size):self.file=file;self.size=size;self.remaining=size
    def seek(self,pos):
        if pos!=0:raise ValueError('Unsupported resident-engine seek')
        self.remaining=self.size;return self.file.seek(0)
    def read(self,size=-1):
        n=self.remaining if size<0 else min(size,self.remaining)
        data=self.file.read(n);self.remaining-=len(data);return data

class _ResidentEngine(core.Engine):
    """Reuse a ready local ClamAV daemon; never launch a fresh CLI scanner."""
    def __init__(self,engine):
        self.engine=engine;self.name=engine.name;self.version=engine.version
    def scan(self,f,cancel,size):
        if size>DAEMON_BYTES:return core.Engine().scan(f,cancel,size)
        budget=_DeadlineCancel(cancel,DAEMON_SECONDS)
        try:return self.engine.scan(_BoundedImage(f,size),budget,size)
        except core.Cancelled:
            if cancel.is_set():raise
            return core.EngineResult('incomplete',detail='Optional resident engine exceeded the background inspection time budget')

def _feed_revision():
    with intel.snapshot() as db:
        from .reviewed_intel import generation
        return (generation(db),tuple(db.execute('SELECT name,source_sha256 FROM sources ORDER BY name')) if db is not None else ())

def _candidate_token(row):
    """Do not probe non-local, linked, private Guard or placeholder paths."""
    p=pa._validate_local_image(row.image)
    if len(p.parts)>96 or len(str(p))>4096:raise ValueError('Executable path depth/length cap')
    if core.is_under(p,core.abs_path(core.STATE)):raise ValueError('Guard private storage excluded')
    # Parent check before opening or following any endpoint. The actual
    # inspection pins/validates parents again while opening and verifies file hash.
    for q in p.parents:
        st=q.lstat()
        if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError('Linked executable ancestor refused')
    st=p.lstat()
    if core.reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_size<1:
        raise ValueError('Non-ordinary executable')
    if getattr(st,'st_file_attributes',0)&(0x1000|0x40000|0x400000):raise ValueError('Offline/cloud placeholder excluded')
    if row.image_identity is not None and row.image_identity!=(st.st_dev,st.st_ino):
        raise ValueError('Named image does not match process image')
    path_key=hashlib.blake2b(os.fsencode(os.path.normcase(str(p))),digest_size=16).digest()
    return (path_key,core.identity(st)),st.st_size

def _priority(row):
    # Prioritize context only; still never infer a malicious verdict from location.
    path=(row.image or '').lower().replace('\\','/')
    return any('/'+part+'/' in path for part in ('downloads','tmp','temp'))

class Observer:
    """One bounded, serial pass every 30s; never blocks primary monitoring indefinitely."""
    def __init__(self,report,status,cancel,*,snapshot=None,inspect=None,precheck=None,clock=time.monotonic,revision=None):
        self.report=report;self.status_callback=status;self.cancel=cancel
        self.snapshot_fn=snapshot or (lambda:pa.snapshot(SNAPSHOT_LIMIT,budget_seconds=SNAPSHOT_SECONDS))
        self.inspect_fn=inspect or (lambda row,engine,cancel:pa.inspect_image(row,engine,cancel,
                reader=lambda pid:pa.read_process(pid,timeout=QUERY_SECONDS),max_bytes=HASH_BYTES,read_seconds=HASH_SECONDS))
        self.precheck=precheck or _candidate_token
        self.clock=clock;self.revision_fn=revision or _feed_revision
        self.previous=None;self.pending=collections.OrderedDict();self.cache=collections.OrderedDict();self.alerted=collections.OrderedDict()
        self.version=None;self.next_due=0.;self.samples=0;self.analysed=0;self.skipped=0;self.errors=0;self.reported=0
        self.last_count=0;self.last_partial=False;self.last_unavailable=0
    def summary(self,warning=''):
        return {'observed':self.last_count,'unavailable':self.last_unavailable,'samples':self.samples,
                'queued':len(self.pending),'inspected':self.analysed,'skipped':self.skipped,
                'errors':self.errors,'alerts':self.reported,'partial':self.last_partial,
                'warning':warning,'sample_time':time.time()}
    @staticmethod
    def _remember(cache,key,value):
        cache[key]=value;cache.move_to_end(key)
        if len(cache)>CACHE_LIMIT:cache.popitem(last=False)
    def _admit(self,new):
        # Drop exited or stale pending identities. If a sample is partial
        # this may defer candidates, never imply that they were covered.
        current={row.key:row for row in new.rows if row.key and row.image}
        for key,row in list(self.pending.items()):
            if key not in current or not pa.same_image(row,current[key]):self.pending.pop(key,None)
        old={r.key:r for r in self.previous.rows if r.key} if self.previous else {}
        chosen=[]
        for key,row in current.items():
            prior=old.get(key)
            if prior is None or not pa.same_image(prior,row):
                chosen.append(row)
        # Within a bounded process snapshot, favor new/changed user-writable
        # launch locations. This is prioritization, not a threat conclusion.
        for row in reversed(sorted(chosen,key=lambda r:(not _priority(r),r.pid))):
            if row.key in self.pending:self.pending.pop(row.key)
            self.pending[row.key]=row;self.pending.move_to_end(row.key,last=False)
            if len(self.pending)>QUEUE_LIMIT:self.pending.popitem(last=True);self.skipped+=1
        self.previous=new
    def tick(self,engine):
        if self.cancel.is_set() or self.clock()<self.next_due:return False
        # Set the next start before work and finally postpone if the pass
        # overran; never catch up in bursts.
        self.next_due=self.clock()+INTERVAL
        warning='Periodic process samples; not execution blocking. Short-lived or inaccessible processes may be missed.'
        try:
            sample=self.snapshot_fn()
            if self.cancel.is_set():return False
            self.samples+=1;self.last_count=len(sample.rows)
            self.last_unavailable=sum(not r.key or not r.image for r in sample.rows)
            self.last_partial=bool(sample.truncated or sample.failures or self.last_unavailable)
            self.errors+=sample.failures
            if self.last_partial:warning+=' Snapshot incomplete or capped.'
            try:revision=self.revision_fn()
            except Exception:
                revision=None
                warning+=' Local reputation revision unavailable.'
            if revision is not None and self.version is not None and revision!=self.version:
                # A changed trusted-feed snapshot allows rechecking previously
                # observed processes, still only one file per interval.
                self.cache.clear();self.previous=None
            if revision is not None:self.version=revision
            self._admit(sample)
            start=self.clock()
            # Some candidates can be cache hits/too large/inaccessible. Limit
            # metadata lookups and one byte stream per interval.
            for _ in range(MAX_CANDIDATE_PRECHECKS):
                if not self.pending or self.cancel.is_set() or self.clock()-start>HASH_SECONDS:break
                _,row=self.pending.popitem(last=False)
                try:key,size=self.precheck(row)
                except (OSError,ValueError):
                    self.skipped+=1;continue
                if key in self.cache:
                    self.cache.move_to_end(key);self.skipped+=1;continue
                if size>HASH_BYTES:
                    self._remember(self.cache,key,'size excluded');self.skipped+=1;continue
                # Existing broad file monitoring handles full signatures. Use
                # only a ready resident daemon for tiny files; Windows and
                # non-daemon paths are bounded hash/static/reputation checks.
                chosen=(_ResidentEngine(engine) if isinstance(engine,core.DaemonEngine)
                        and engine.version and size<=DAEMON_BYTES else core.Engine())
                outcome=self.inspect_fn(row,chosen,self.cancel)
                if self.cancel.is_set():break
                if not outcome.digest or outcome.file_id!=key[1]:
                    self.errors+=1
                    # Do not retry a raced/unreadable file every 30s without a
                    # new process identity or changed feed snapshot.
                    self._remember(self.cache,key,'incomplete')
                    break
                self.analysed+=1
                self._remember(self.cache,key,outcome.digest)
                if outcome.status in ('Engine detection (file only)','Reported hash match (review)','User-reported hash (review)'):
                    # Do not persist normal paths/PIDs/names; durable evidence
                    # for actual review findings has bounded file path/hash.
                    severity='detected' if outcome.status=='Engine detection (file only)' else 'review'
                    tag=(outcome.digest,severity)
                    if tag not in self.alerted:
                        self._remember(self.alerted,tag,True)
                        self.report(row,outcome,severity);self.reported+=1
                break # at most one byte stream, regardless of verdict
        except core.Cancelled:
            if not self.cancel.is_set():self.errors+=1;warning+=' Process assessment cancelled.'
        except Exception as e:
            self.errors+=1;self.last_partial=True
            warning+=' Process sampling incomplete: '+type(e).__name__+'.'
        finally:
            # Even a failed query must not busy-loop or make the main
            # device monitor appear fully covered.
            self.next_due=max(self.next_due,self.clock()+INTERVAL)
            self.status_callback(self.summary(warning))
        return True
