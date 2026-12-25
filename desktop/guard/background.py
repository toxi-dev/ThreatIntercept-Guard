"""One explicitly enabled, per-user monitor in a separate process.

No sockets, privilege changes, auto-start, service registration or PID signaling.
Control files live in private Guard storage and are validated; the OS releases
cross-process locks on exit. A stale PID/status never proves protection active.
"""
from __future__ import annotations
import contextlib, dataclasses, json, math, os, re, secrets, stat, subprocess, sys, threading, time
from pathlib import Path
from . import core, monitor, __version__

SCHEMA=1
START_TIMEOUT=45
HEARTBEAT_TIMEOUT=15
MAX_CONTROL_BYTES=128*1024
NONCE=re.compile(r"[0-9a-f]{32}\Z")
ACTIVE_PHASES={"starting","running","stopping"}
APP_MUTEX="ThreatInterceptGuardBackground_v1"
SETUP_MUTEX="ThreatInterceptGuardSetup_v1"

class Busy(RuntimeError):pass

def _windows_create_private(path):
    """Create only a new Guard-owned directory with an explicit user/System/Admin DACL."""
    import ctypes
    from ctypes import wintypes
    adv=ctypes.WinDLL("advapi32",use_last_error=True);kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.GetCurrentProcess.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    kernel.LocalFree.argtypes=[ctypes.c_void_p]
    token=wintypes.HANDLE();size=wintypes.DWORD()
    adv.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    adv.ConvertSidToStringSidW.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p]
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(),8,ctypes.byref(token)):raise ctypes.WinError(ctypes.get_last_error())
    sidtext=ctypes.c_void_p();descriptor=ctypes.c_void_p()
    try:
        adv.GetTokenInformation(token,1,None,0,ctypes.byref(size))
        if not 0<size.value<=65536:raise ValueError("Invalid user token")
        data=ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token,1,data,size.value,ctypes.byref(size)):raise ctypes.WinError(ctypes.get_last_error())
        sid=ctypes.cast(data,ctypes.POINTER(ctypes.c_void_p))[0]
        if not adv.ConvertSidToStringSidW(sid,ctypes.byref(sidtext)):raise ctypes.WinError(ctypes.get_last_error())
        owner=ctypes.wstring_at(sidtext)
        if not re.fullmatch(r"S-1-(?:\d+-)+\d+",owner):raise ValueError("Invalid user SID")
        # Protected DACL, inherited only by the user's own control files.
        sddl=f"O:{owner}D:P(A;OICI;FA;;;{owner})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,ctypes.byref(descriptor),None):raise ctypes.WinError(ctypes.get_last_error())
        class Attributes(ctypes.Structure):
            _fields_=[("nLength",wintypes.DWORD),("lpSecurityDescriptor",ctypes.c_void_p),("bInheritHandle",wintypes.BOOL)]
        attr=Attributes(ctypes.sizeof(Attributes),descriptor,False)
        kernel.CreateDirectoryW.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(Attributes)]
        if not kernel.CreateDirectoryW(str(path),ctypes.byref(attr)):
            code=ctypes.get_last_error()
            if code!=183:raise ctypes.WinError(code)
    finally:
        if descriptor:kernel.LocalFree(descriptor)
        if sidtext:kernel.LocalFree(sidtext)
        kernel.CloseHandle(token)

def _private_dir(path,create):
    path=core.abs_path(path)
    if os.name=="nt" and create and not path.exists():
        _windows_create_private(path)
    elif create:
        core.ensure_private_dir(path)
    # Check before reading or writing any control file. Never repair existing ACLs.
    st=path.lstat()
    if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError("Unsafe background control directory")
    if os.name=="nt":
        if not core.windows_owned_by_current_user(path):raise PermissionError("Background control storage is not privately owned. Run Guard as your normal user; no ACL changes were made.")
    elif st.st_uid!=os.geteuid() or st.st_mode&0o077:raise PermissionError("Background control storage must be privately owned (0700)")
    return path

def directory(create=False):
    base=core.abs_path(core.STATE)
    path=base/"background-protection"
    if not create and not path.exists() and not path.is_symlink():return None
    # Verify ancestors before creating or trusting either directory.
    for parent in base.parents:
        if core.reparse(parent.lstat()):raise ValueError("Linked control ancestor refused")
    _private_dir(base,create)
    return _private_dir(path,create)

def _checked_file(path,st):
    if core.reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError("Unsafe background control file")
    if os.name=="nt":
        # Inherited DACL from private control directory; owner/mutation check
        # on each lock/control file prevents replacing it with a shared object.
        if not core.windows_owned_by_current_user(path):raise PermissionError("Untrusted background control file ACL")
    elif st.st_uid!=os.geteuid() or st.st_mode&0o077:raise PermissionError("Untrusted background control file owner/mode")

@contextlib.contextmanager
def lock(path):
    """Nonblocking process lock; the lock file is never unlinked or PID-killed."""
    path=Path(path)
    flags=os.O_RDWR|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)
    created=False
    try:fd=os.open(path,flags|os.O_CREAT|os.O_EXCL,0o600);created=True
    except FileExistsError:
        _checked_file(path,path.lstat());fd=os.open(path,flags)
    held=False
    try:
        if created and os.name=='nt' and not core.windows_owned_by_current_user(path):_windows_make_owner(path)
        st=os.fstat(fd);_checked_file(path,st)
        current=path.lstat()
        if core.reparse(current) or (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino):raise ValueError("Changed background lock")
        if os.name=="nt":
            import msvcrt
            # A byte-range lock may extend past EOF; no file content is trusted.
            try:os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
            except OSError:yield False;return
        else:
            import fcntl
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:yield False;return
        held=True;yield True
    finally:
        if held:
            if os.name=="nt":
                import msvcrt
                os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(fd,fcntl.LOCK_UN)
        os.close(fd)

def _read(path):
    try:
        st=path.lstat();_checked_file(path,st)
        f,s=core.regular_open(path)
        with f:
            if s.st_size>MAX_CONTROL_BYTES:raise ValueError("Oversized background control record")
            obj=json.load(f)
        if not isinstance(obj,dict):raise ValueError("Invalid background control record")
        return obj
    except FileNotFoundError:return {}

def _write(path,obj):
    data=json.dumps(obj,ensure_ascii=True,separators=(",",":")).encode("utf-8")
    if len(data)>MAX_CONTROL_BYTES:raise ValueError("Oversized control record")
    tmp=path.with_name(path.name+"."+secrets.token_hex(8)+".tmp")
    try:
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        if os.name=="nt" and not core.windows_owned_by_current_user(tmp):_windows_make_owner(tmp)
        _checked_file(tmp,tmp.lstat())
        # Windows readers may briefly prevent replacement; retry boundedly.
        for attempt in range(10):
            try:os.replace(tmp,path);break
            except PermissionError:
                if attempt==9:raise
                time.sleep(.025)
    finally:
        if tmp.exists():tmp.unlink()

def _windows_make_owner(path):
    """Set owner to current token user on a freshly created private control file.
    Refuse unknown objects; never change user/system files or existing ACLs."""
    import ctypes
    from ctypes import wintypes
    adv=ctypes.WinDLL("advapi32",use_last_error=True);kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.GetCurrentProcess.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    token=wintypes.HANDLE();needed=wintypes.DWORD()
    adv.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    adv.SetNamedSecurityInfoW.argtypes=[wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
    adv.SetNamedSecurityInfoW.restype=wintypes.DWORD
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(),8,ctypes.byref(token)):raise ctypes.WinError(ctypes.get_last_error())
    try:
        adv.GetTokenInformation(token,1,None,0,ctypes.byref(needed))
        if not 0<needed.value<=65536:raise ValueError("Invalid control owner token")
        buf=ctypes.create_string_buffer(needed.value)
        if not adv.GetTokenInformation(token,1,buf,needed.value,ctypes.byref(needed)):raise ctypes.WinError(ctypes.get_last_error())
        st=path.lstat()
        if core.reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError("Unsafe control object")
        sid=ctypes.cast(buf,ctypes.POINTER(ctypes.c_void_p))[0]
        ret=adv.SetNamedSecurityInfoW(str(path),1,1,sid,None,None,None)
        if ret:raise ctypes.WinError(ret)
        if not core.windows_owned_by_current_user(path):raise PermissionError("Control ownership check failed")
    finally:kernel.CloseHandle(token)

def policy_data(policy):
    row=dataclasses.asdict(policy);row["roots"]=[str(p) for p in policy.roots];return row

def parse_policy(data):
    if not isinstance(data,dict) or set(data)!={"roots","confirmed","isolate_review","native_notifications","interval","scope"}:raise ValueError("Invalid stored monitor policy")
    roots=data["roots"]
    if not isinstance(roots,list) or len(roots)>8 or any(not isinstance(p,str) or len(p)>32767 for p in roots):raise ValueError("Invalid monitor roots")
    interval=data["interval"]
    if type(interval) not in (int,float) or not monitor.MIN_INTERVAL<=interval<=60:raise ValueError("Invalid polling interval")
    return monitor.validate_policy(monitor.Policy(tuple(Path(p) for p in roots),data["confirmed"],data["isolate_review"],data["native_notifications"],interval,data["scope"]))

def _verified_record(data):
    if not data:return {}
    if data.get("schema")!=SCHEMA or not isinstance(data.get("session"),str) or not NONCE.fullmatch(data["session"]):raise ValueError("Invalid background status")
    if data.get("phase") not in ACTIVE_PHASES|{"stopped","failed"}:raise ValueError("Invalid background phase")
    for key in ("started","heartbeat"):
        if type(data.get(key)) not in (int,float) or not math.isfinite(data[key]):raise ValueError("Invalid background timestamp")
    if not isinstance(data.get("version"),str) or not isinstance(data.get("policy"),dict):raise ValueError("Invalid background worker version/policy")
    if not isinstance(data.get("engine"),str) or not isinstance(data.get("engine_version"),str) or not isinstance(data.get("notice"),str):raise ValueError("Invalid background text")
    if type(data.get("alerts")) is not int or data["alerts"]<0:raise ValueError("Invalid background alert count")
    health=data.get("health")
    if health is not None:
        if not isinstance(health,dict):raise ValueError("Invalid background health")
        fields=["tracked","scanned","pending","alerts","errors","skipped"]
        if health.get("scope")=="device":fields+=["volumes","sweeps","visited"]
        if any(type(health.get(k)) is not int or health[k]<0 for k in fields) or not isinstance(health.get("warning"),str) or type(health.get("time")) not in (int,float) or not math.isfinite(health["time"]):raise ValueError("Invalid background coverage status")
    if type(data.get("process_observation_authorized",False)) is not bool:raise ValueError("Invalid process observation consent")
    ph=data.get("process_health")
    if ph is not None:
        keys=("observed","unavailable","samples","queued","inspected","skipped","errors","alerts")
        if not data.get("process_observation_authorized") or not isinstance(ph,dict) or any(type(ph.get(k)) is not int or ph[k]<0 for k in keys):
            raise ValueError("Invalid background process observation state")
        if type(ph.get("partial")) is not bool or not isinstance(ph.get("warning"),str) or len(ph["warning"])>1000 or type(ph.get("sample_time")) not in (int,float) or not math.isfinite(ph["sample_time"]):
            raise ValueError("Invalid background process observation state")
    return data

def _stop_requested(base,session):
    row=_read(base/"stop.json")
    return row.get("schema")==SCHEMA and row.get("session")==session

def _snapshot(base):
    with lock(base/"instance.lock") as free:
        try:row=_verified_record(_read(base/"status.json"))
        except (OSError,ValueError):return {"active":not free,"phase":"unknown" if not free else "failed","notice":"Background status could not be verified."}
        if not row:return {"active":not free,"phase":"unknown" if not free else "off"}
        age=time.time()-row["heartbeat"]
        if free:
            active=row["phase"]=="starting" and -5<=age<=START_TIMEOUT
            if not active and row["phase"] in ACTIVE_PHASES:
                return {**row,"active":False,"phase":"failed","notice":"Background worker exited unexpectedly; protection is off."}
        else:
            active=True
            if row["phase"] not in ACTIVE_PHASES:row={**row,"phase":"stopping"}
            elif age>HEARTBEAT_TIMEOUT or age<-5:row={**row,"phase":"unknown","notice":"Worker holds its local lock but heartbeat is stale; coverage is unknown."}
        if active:
            try:
                if _stop_requested(base,row["session"]):row={**row,"phase":"stopping"}
            except (OSError,ValueError):return {**row,"active":True,"phase":"unknown","notice":"Stop control could not be verified."}
        return {**row,"active":active}

def snapshot():
    try:
        base=directory()
        if base is None:return {"active":False,"phase":"off"}
        return _snapshot(base)
    except (OSError,ValueError):return {"active":True,"phase":"unknown","notice":"Background control storage could not be verified. No changes were made."}

@contextlib.contextmanager
def maintenance():
    """Exclude worker launch/monitoring during local mutating operations."""
    base=directory(True)
    with lock(base/"gate.lock") as acquired:
        if not acquired:raise Busy("Another Guard operation is in progress.")
        if _snapshot(base)["active"]:raise Busy("Stop background protection in Guard before this operation.")
        yield

def _command(session):
    if getattr(sys,"frozen",False):return [sys.executable,"--protection-worker",session]
    return [sys.executable,"-m","guard.background","--protection-worker",session]

def _launch(session):
    flags=0;kw={}
    if os.name=="nt":flags=subprocess.DETACHED_PROCESS|subprocess.CREATE_NEW_PROCESS_GROUP
    else:kw["start_new_session"]=True
    env={**os.environ,"PYINSTALLER_RESET_ENVIRONMENT":"1","PYTHONDONTWRITEBYTECODE":"1"}
    # Source starts with the exact installed package path, not caller's cwd.
    cwd=Path(sys.executable).parent if getattr(sys,"frozen",False) else Path(__file__).resolve().parents[1]
    return subprocess.Popen(_command(session),cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,creationflags=flags,**kw)

def _reserve(base,policy,allow_purge,observe_processes=False):
    policy=monitor.validate_policy(policy)
    if type(observe_processes) is not bool or (observe_processes and policy.scope!="device"):raise ValueError("Process observation needs separate authorization with whole-device scope")
    if policy.confirmed=="purge" and allow_purge is not True:raise ValueError("Explicit permanent deletion approval required")
    if _snapshot(base)["active"]:raise Busy("Background protection is already active. Reopen Guard to review or stop it.")
    session=secrets.token_hex(16);now=time.time()
    row={"schema":SCHEMA,"session":session,"phase":"starting","started":now,"heartbeat":now,"version":__version__,"policy":policy_data(policy),"purge_authorized":allow_purge is True,"process_observation_authorized":observe_processes,"process_health":None,"pid":None,"health":None,"engine":"","engine_version":"","alerts":0,"notice":""}
    _write(base/"stop.json",{"schema":SCHEMA,"session":""})
    _write(base/"status.json",row)
    return session,row

def start(policy,allow_purge=False,launcher=_launch,*,observe_processes=False):
    base=directory(True)
    with lock(base/"gate.lock") as allowed:
        if not allowed:raise Busy("Another Guard operation is in progress.")
        session,row=_reserve(base,policy,allow_purge,observe_processes)
        try:launcher(session)
        except Exception:
            _write(base/"status.json",{**row,"phase":"failed","notice":"Unable to start background worker."});raise
        return session

def request_stop():
    base=directory()
    if base is None:return False
    with lock(base/"gate.lock") as acquired:
        if not acquired:raise Busy("Another Guard operation is in progress; retry stopping.")
        row=_snapshot(base)
        if not row["active"]:return False
        session=row.get("session")
        if not isinstance(session,str) or not NONCE.fullmatch(session):raise ValueError("Cannot verify worker identity; no stop request sent.")
        # Cancel a fresh reservation that has not acquired its lifetime lock.
        # Holding gate prevents a late starting worker from consuming it.
        with lock(base/"instance.lock") as free:
            if free:
                original=_verified_record(_read(base/"status.json"))
                if original.get("session")==session and original.get("phase")=="starting":
                    _write(base/"status.json",{**original,"phase":"stopped","heartbeat":time.time(),"notice":"Background start cancelled."})
                    return True
        _write(base/"stop.json",{"schema":SCHEMA,"session":session})
        return True

@contextlib.contextmanager
def _native_lifetime():
    """Block direct Windows setup/uninstall while a monitor process is alive."""
    if os.name!="nt":yield;return
    import ctypes
    from ctypes import wintypes
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR];kernel.CreateMutexW.restype=wintypes.HANDLE
    kernel.OpenMutexW.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.LPCWSTR];kernel.OpenMutexW.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    handles=[]
    try:
        for name in (APP_MUTEX,"Global\\"+APP_MUTEX):
            h=kernel.CreateMutexW(None,False,name)
            if h:handles.append(h)
            elif name==APP_MUTEX:raise ctypes.WinError(ctypes.get_last_error())
        # Setup creates its own mutex before replacing any app files.
        for name in (SETUP_MUTEX,"Global\\"+SETUP_MUTEX):
            h=kernel.OpenMutexW(0x00100000,False,name)
            if h:kernel.CloseHandle(h);raise Busy("Guard installer is running. Finish installation first.")
            if ctypes.get_last_error() not in (2,):raise Busy("Cannot verify installer is idle.")
        yield
    finally:
        for h in handles:kernel.CloseHandle(h)

def _report_process_alert(worker,process,assessment,severity):
    """Report exact process-file evidence without ever invoking remediation."""
    if severity not in ("detected","review") or not re.fullmatch(r"[a-f0-9]{64}",assessment.digest):
        raise ValueError("Invalid background process evidence")
    if worker.cancel.is_set():return
    worker.alerts+=1
    action="Running executable observation; notification only. Close the process normally, then perform a fresh file scan for any eligible review."
    alert={"time":core.now(),"status":severity,"path":core.safe_display(process.image or "")[:1200],
           "engine":core.safe_display(assessment.engine)[:240],"signature":core.safe_display(assessment.signature)[:240],
           "evidence":[f"Process image SHA-256: {assessment.digest}",assessment.status]+[core.safe_display(x)[:220] for x in assessment.evidence[:6]],
           "action":action,"quarantine_id":None}
    try:worker.alert_writer(alert)
    except (OSError,ValueError):alert["action"]+="; local alert history could not be saved"
    worker.event("alert",alert)
    if worker.policy.native_notifications and time.monotonic()-worker.last_notify>=15:
        worker.last_notify=time.monotonic()
        def send():
            ok=worker.notifier(severity)
            worker.event("notification",{"requested":ok,"detail":"Native notification requested; OS settings may suppress it." if ok else "Native notification unavailable; in-app alert retained."})
        threading.Thread(target=send,daemon=True,name="guard-process-alert").start()


def _run_session(base,session,cancel,external_emit=None):
    """Acquire launch gate briefly and retain only the worker lifetime lock."""
    with contextlib.ExitStack() as lifetime:
        deadline=time.monotonic()+15
        while True:
            with lock(base/"gate.lock") as gate:
                if gate:
                    if not lifetime.enter_context(lock(base/"instance.lock")):raise Busy("A Guard monitor is already running")
                    row=_verified_record(_read(base/"status.json"))
                    if row.get("session")!=session or row.get("phase")!="starting" or not -5<=time.time()-row["heartbeat"]<=START_TIMEOUT:
                        raise ValueError("No matching fresh background request")
                    try:
                        policy=parse_policy(row["policy"])
                        observe_processes=row.get("process_observation_authorized",False)
                        if observe_processes and policy.scope!="device":raise ValueError("Process observation consent requires device scope")
                        if policy.confirmed=="purge" and row.get("purge_authorized") is not True:raise ValueError("Deletion was not explicitly authorized")
                        lifetime.enter_context(_native_lifetime())
                        row["pid"]=os.getpid();row["heartbeat"]=time.time()
                        _write(base/"status.json",row)
                    except Exception:
                        _write(base/"status.json",{**row,"phase":"failed","notice":"Protection did not start; invalid policy or installer busy."})
                        raise
                    break
            if time.monotonic()>=deadline:raise Busy("Guard operation busy")
            time.sleep(.15)
        guard=threading.Lock();finished=threading.Event()
        from . import auto_updates
        threading.Thread(target=auto_updates.worker,args=(finished,),daemon=True,name="guard-background-updates").start()
        failed=False;dirty=True;interrupted=False
        def emit(kind,data):
            nonlocal failed,dirty
            with guard:
                if kind=="running":
                    if not cancel.is_set():row["phase"]="running"
                    row["engine"]=str(data.get("engine",""))[:300];row["engine_version"]=str(data.get("version",""))[:300]
                elif kind=="status":row["health"]=data
                elif kind=="process_status":row["process_health"]=data
                elif kind=="alert":
                    row["alerts"]+=1;row["last_alert"]=data;row["notice"]="New protection alert. Reopen Guard to review. "+str(data.get("action",""))[:300]
                elif kind=="notification":row["notice"]=str(data.get("detail",""))[:500]
                elif kind=="error":
                    failed=True;row["notice"]=str(data.get("detail","Monitoring failed."))[:500]
                elif kind=="stopped":
                    row["scanned"]=int(data.get("scanned",0));row["alerts"]=int(data.get("alerts",row["alerts"]))
                dirty=True
            if external_emit:external_emit(kind,data)
        def control():
            nonlocal dirty,failed
            last=0.
            while not finished.is_set():
                try:
                    if _stop_requested(base,session):cancel.set()
                    with guard:
                        if cancel.is_set() and row["phase"]!="stopping":row["phase"]="stopping";dirty=True
                        now=time.monotonic()
                        if dirty or now-last>=4:
                            row["heartbeat"]=time.time();state=dict(row);dirty=False
                        else:state=None
                    if state is not None:_write(base/"status.json",state);last=time.monotonic()
                except (OSError,ValueError):
                    # An unverifiable control/status path is fail-closed. No
                    # monitoring should run if the owner cannot control it.
                    with guard:failed=True;row["notice"]="Background control failed; protection stopped."
                    cancel.set()
                    return
                finished.wait(.5)
        heartbeat=threading.Thread(target=control,daemon=True);heartbeat.start()
        try:
            if _stop_requested(base,session):cancel.set()
            if observe_processes and not cancel.is_set():
                from .background_process import Observer
                def report(process,assessment,severity):_report_process_alert(worker,process,assessment,severity)
                observer=Observer(report,lambda summary:emit("process_status",summary),cancel)
                # Reuse the primary device monitor's actual engine and existing
                # lifetime lock, with no second scanning thread. Process work
                # executes only after an ordinary bounded file sweep slice.
                class ObservedDeviceMonitor(monitor.DeviceMonitor):
                    def cycle(self,engine):
                        super().cycle(engine)
                        observer.tick(engine)
                worker=ObservedDeviceMonitor(policy,emit,cancel)
            else:
                worker=(monitor.DeviceMonitor if policy.scope=="device" else monitor.FolderMonitor)(policy,emit,cancel)
            if not cancel.is_set():worker.run()
        except KeyboardInterrupt:
            interrupted=True;cancel.set()
        except Exception:
            failed=True;row["notice"]="Background monitor stopped after an internal error."
        finally:
            finished.set();heartbeat.join(5)
            if heartbeat.is_alive():
                # Do not publish a terminal state while its writer is still live.
                cancel.set();heartbeat.join()
            with guard:
                row["phase"]="failed" if failed else "stopped"
                row["heartbeat"]=time.time()
                if not failed:row["notice"]="Background protection is off."
                state=dict(row)
            _write(base/"status.json",state)
        return 130 if interrupted else 2 if failed else 0

def run_foreground(policy,emit,cancel,allow_purge=False,*,observe_processes=False):
    """Existing CLI foreground monitor also participates in single-instance coordination."""
    base=directory(True)
    with lock(base/"gate.lock") as acquired:
        if not acquired:raise Busy("Another Guard operation is in progress.")
        session,_=_reserve(base,policy,allow_purge,observe_processes)
    return _run_session(base,session,cancel,emit)

def worker_main(session):
    if not isinstance(session,str) or not NONCE.fullmatch(session):return 2
    try:
        base=directory()
        if base is None:return 2
        return _run_session(base,session,threading.Event())
    except (OSError,ValueError,Busy):return 2

if __name__=="__main__":
    raise SystemExit(worker_main(sys.argv[2]) if len(sys.argv)==3 and sys.argv[1]=="--protection-worker" else 2)
