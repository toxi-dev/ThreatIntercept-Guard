from __future__ import annotations
import collections, dataclasses, datetime, hashlib, json, math, os, re, shutil, socket
import stat, struct, subprocess, threading, time, uuid, tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Callable

BLOCK = 1024 * 1024
SAMPLE = 256 * 1024
MAX_ENGINE_FILE = 100 * 1024 * 1024
STATE = Path.home() / ".threatintercept-guard"
# The standard, harmless EICAR test is not a virus.
EICAR_SHA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
SIGNATURES = {EICAR_SHA: "EICAR standard antivirus test (harmless)"}
SUSPICIOUS = {"powershell encoded command": re.compile(rb"(?i)(?:powershell|pwsh)(?:[.]exe)?[^\r\n]{0,180}\s-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}"),
              "download then execute pattern": re.compile(rb"(?i)(?:curl|wget)[^\r\n]{0,300}\|\s*(?:bash|sh)\b"),
              "PowerShell in-memory execution pattern": re.compile(rb"(?i)\b(?:invoke-expression|iex)\s*\(")}
class Cancelled(Exception): pass
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def abs_path(p): return Path(os.path.abspath(os.path.expanduser(str(p))))
def reparse(s): return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)
def identity(s):
    # Windows Python lstat/fstat ctime diverges after rename (creation
    # versus metadata-change timestamp). Use stable birth time on Windows.
    stamp=getattr(s,"st_birthtime_ns",None) if os.name=="nt" else s.st_ctime_ns
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,stamp)
def is_under(path, parent):
    try: return path.is_relative_to(parent)
    except ValueError: return False
def check_cancel(cancel):
    if cancel.is_set(): raise Cancelled()
@contextmanager
def pin_parents(p, mutation=False):
    """Anchor a path without traversing links. On Windows, mutation holds
    handles to each ancestor without delete/write sharing until completion."""
    p=abs_path(p)
    if os.name!="nt":
        fd=os.open(p.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for part in p.parts[1:-1]:
                new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd);fd=new
            yield fd
        finally:os.close(fd)
    elif mutation:
        import ctypes
        from ctypes import wintypes
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        create=k.CreateFileW
        create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
        create.restype=wintypes.HANDLE
        close=k.CloseHandle;close.argtypes=[wintypes.HANDLE];close.restype=wintypes.BOOL
        invalid=ctypes.c_void_p(-1).value
        handles=[]
        try:
            for d in reversed(p.parents):
                # FILE_READ_ATTRIBUTES, FILE_SHARE_READ, OPEN_EXISTING,
                # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
                h=create(str(d),0x80,1,None,3,0x02200000,None)
                if h==invalid or h is None:raise OSError("Cannot pin Windows ancestor; no move attempted")
                handles.append(h)
                st=d.lstat()
                if reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError("Unsafe Windows ancestor")
            yield None
        finally:
            for h in reversed(handles):close(h)
    else:
        for d in p.parents:
            st=d.lstat()
            if reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError("Linked/reparse parent refused")
        yield None

def regular_open(p):
    p = abs_path(p)
    before = p.lstat()
    if reparse(before) or not stat.S_ISREG(before.st_mode): raise ValueError("Not a regular non-link file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os,"O_BINARY",0) | getattr(os,"O_NONBLOCK",0)
    with pin_parents(p) as parent:
        fd=os.open(p.name,flags,dir_fd=parent) if parent is not None else os.open(p,flags)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or identity(s) != identity(before): raise ValueError("File changed before opening")
        return os.fdopen(fd,"rb"), s
    except BaseException:
        os.close(fd); raise
def safe_display(p):
    # Avoid escape sequences or newlines emitted by attacker-controlled names.
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(p))
def summary_counter():
    return {"files":0,"bytes":0,"detected":0,"review":0,"no_match":0,"hash_only":0,"incomplete":0,"errors":0,"skipped":0}
@dataclasses.dataclass
class Finding:
    path: str
    status: str
    size: int = 0
    sha256: str = ""
    file_type: str = ""
    signature: str = ""
    evidence: list[str] = dataclasses.field(default_factory=list)
    engine: str = ""
    confirmed: bool = False
    file_id: tuple | None = None
    def as_dict(self):
        d = dataclasses.asdict(self); d.pop("file_id",None); return d
@dataclasses.dataclass
class EngineResult:
    status: str
    label: str = ""
    detail: str = ""
class Engine:
    name = "Signature engine not ready"
    version = ""
    def scan(self,f,cancel,size): return EngineResult("unavailable", detail="No verified malware signature engine is ready; exact hashes and bounded static inspection only.")
def parse_reply(reply):
    # ClamAV reports heuristic/PUA/limit alerts with FOUND as well. Never
    # permit those uncertain classifications to authorize a move.
    if reply.endswith(" FOUND"):
        label = reply.rsplit(":",1)[-1].removesuffix(" FOUND").strip()
        if not label: return EngineResult("incomplete", detail="Missing engine signature")
        if "limit" in label.lower() or "encrypted" in label.lower(): return EngineResult("incomplete",label,"Engine limit or encrypted content")
        if label.lower().startswith(("heuristics.","pua.")): return EngineResult("review",label,"Heuristic or potentially unwanted software; false positives are possible")
        return EngineResult("detected",label)
    if reply.endswith(": OK"): return EngineResult("no_match")
    return EngineResult("incomplete", detail=safe_display(reply)[:240] or "No engine response")
class DaemonEngine(Engine):
    name = "ClamAV local daemon"
    def __init__(self,path):
        self.path = Path(path)
        # No TCP endpoint, even loopback. Only known local socket.
        with self.connect() as s:
            s.sendall(b"zVERSION\0")
            self.version = self.read_reply(s,threading.Event(),8)
            if not self.version.startswith("ClamAV "):raise ValueError("Local socket did not authenticate as ClamAV protocol version")
    def connect(self):
        if not stat.S_ISSOCK(self.path.lstat().st_mode): raise ValueError("Not a UNIX socket")
        s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        s.settimeout(4)
        try: s.connect(str(self.path));return s
        except BaseException:s.close();raise
    @staticmethod
    def read_reply(s,cancel,timeout=120):
        out=bytearray(); end=time.monotonic()+timeout
        s.settimeout(1)
        while len(out)<8192 and time.monotonic()<end:
            check_cancel(cancel)
            try:b=s.recv(2048)
            except socket.timeout:continue
            if not b:break
            out.extend(b)
            if b"\0" in out:break
        return out.partition(b"\0")[0].decode("utf-8","replace").strip()
    def scan(self,f,cancel,size):
        if size>MAX_ENGINE_FILE:return EngineResult("incomplete",detail="File exceeds this client's 100 MiB engine limit")
        try:
            with self.connect() as s:
                s.sendall(b"zINSTREAM\0")
                f.seek(0)
                while True:
                    check_cancel(cancel)
                    b=f.read(BLOCK)
                    if not b:break
                    s.sendall(struct.pack("!I",len(b))+b)
                s.sendall(b"\0\0\0\0")
                return parse_reply(self.read_reply(s,cancel))
        except Cancelled:raise
        except OSError as e:return EngineResult("incomplete",detail=f"Local daemon unavailable/stream limit: {type(e).__name__}")
def engine_binary(name):
    exe=name+(".exe" if os.name=="nt" else "")
    if os.name=="nt":
        candidates=[Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"ClamAV"/exe,Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"ClamAV"/exe]
    else:candidates=[Path("/usr/bin")/exe,Path("/usr/local/bin")/exe,Path("/opt/clamav/bin")/exe,Path("/opt/homebrew/bin")/exe]
    for p in candidates:
        try:
            if p.is_file() and os.access(p,os.X_OK):return str(p.resolve())
        except OSError:pass
    return None
def process_flags(): return getattr(subprocess,"CREATE_NO_WINDOW",0) if os.name=="nt" else 0
class CliEngine(Engine):
    name = "ClamAV command line (slower)"
    def __init__(self,exe,database=None,env=None,managed=False):
        self.exe = str(Path(exe).resolve(strict=True))
        self.env=env;self.cwd=str(Path(self.exe).parent) if managed else None
        self.options=[] if database is None else ["--database="+str(database)]
        if managed:self.name="Guard-managed ClamAV";self.options.append("--official-db-only=yes")
        result=subprocess.run([self.exe,"--version",*self.options],capture_output=True,timeout=15,creationflags=process_flags(),env=self.env,cwd=self.cwd)
        if result.returncode:raise ValueError("ClamAV version check failed")
        self.version=result.stdout.decode("utf-8","replace").strip()[:240]
        # Merely reporting a version is not proof the signature database loads.
        # Use a harmless synthetic in-memory fixture, never a user file.
        with tempfile.TemporaryFile() as f:
            sample=b"ThreatIntercept harmless scanner readiness fixture.\n"
            f.write(sample);f.flush();f.seek(0)
            ready=self.scan(f,threading.Event(),len(sample))
        if ready.status!="no_match":raise ValueError("ClamAV engine or definitions not ready")
    def scan(self,f,cancel,size):
        if size>MAX_ENGINE_FILE:return EngineResult("incomplete",detail="File exceeds this client's 100 MiB engine limit")
        f.seek(0)
        try:
            # stdin is a read-only open file; no path races between engine
            # and hash traversal, no shell and no remove/move switches.
            with subprocess.Popen([self.exe,*self.options,"--stdout","--no-summary","--alert-exceeds-max=yes","-"],
                    stdin=f,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=process_flags(),env=self.env,cwd=self.cwd) as proc:
                end=time.monotonic()+120
                while True:
                    if cancel.is_set():
                        proc.kill();proc.communicate();raise Cancelled()
                    try:out,_=proc.communicate(timeout=0.25);break
                    except subprocess.TimeoutExpired:
                        if time.monotonic()>=end:
                            proc.kill();proc.communicate();return EngineResult("incomplete",detail="ClamAV timed out")
                lines=out.decode("utf-8","replace").splitlines()
                results=[parse_reply(l.strip()) for l in lines if l.endswith(" FOUND") or l.endswith(": OK") or l.endswith(" ERROR")]
                if proc.returncode==1 and len(results)==1 and results[0].status not in ("no_match","incomplete"):return results[0]
                if proc.returncode==1 and results:return next((i for i in results if i.status=="incomplete"),EngineResult("incomplete",detail="Ambiguous engine detection"))
                if proc.returncode==0 and len(results)==1 and results[0].status=="no_match" and not any("error" in i.lower() or "warning" in i.lower() for i in lines):return results[0]
                return EngineResult("incomplete",detail="ClamAV did not return a confirmed result (engine/database/configuration)")
        except Cancelled:raise
        except (OSError,ValueError) as e:return EngineResult("incomplete",detail=f"ClamAV error: {type(e).__name__}")
def choose_engine(mode="auto",path=None):
    if mode=="none":return Engine()
    if mode in ("auto","daemon") and os.name!="nt":
        for p in ([path] if path else ["/run/clamav/clamd.ctl","/var/run/clamav/clamd.sock","/run/clamd.scan/clamd.sock","/run/clamav/clamd.sock"]):
            try:return DaemonEngine(p)
            except (OSError,ValueError):pass
    if mode=="auto":
        from . import managed_engine
        selected=managed_engine.engine()
        if selected is not None:return selected
    if mode in ("auto","cli"):
        exe=path if mode=="cli" and path else engine_binary("clamscan")
        if exe:
            try:return CliEngine(exe)
            except (OSError,ValueError,subprocess.SubprocessError):pass
    return Engine()
def update_signatures(cancel):
    exe=engine_binary("freshclam")
    if not exe:return False,"Install official ClamAV (including freshclam) first."
    try:
        with subprocess.Popen([exe],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=process_flags()) as p:
            while True:
                if cancel.is_set():p.kill();p.communicate();return False,"Update stopped."
                try:o,_=p.communicate(timeout=.5);break
                except subprocess.TimeoutExpired:continue
            return p.returncode==0, safe_display(o.decode("utf-8","replace"))[-1600:]
    except OSError as e:return False,f"Updater could not start: {type(e).__name__}"
def classify_sample(sample,p,mode,privacy):
    ev=[]
    if sample.startswith(b"MZ"):
        kind="DOS/Windows executable header"
        if len(sample)>=64:
            off=struct.unpack_from("<I",sample,60)[0]
            if off<=len(sample)-24 and sample[off:off+4]==b"PE\0\0":kind="Windows PE executable"
    elif sample.startswith(b"\x7fELF"):kind="ELF executable/object"
    elif sample.startswith(b"#!"):kind="Script with interpreter header"
    elif sample.startswith(b"PK\x03\x04"):kind="ZIP-family archive"
    elif sample.startswith(b"%PDF-"):kind="PDF document"
    elif sample.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):kind="OLE container"
    elif not sample:kind="Empty file"
    elif b"\0" not in sample[:8192]:kind="Text-like data"
    else:kind="Binary / unclassified"
    ext=p.suffix.lower()
    if kind.startswith(("Windows PE","DOS/Windows","ELF")) and ext in {".txt",".pdf",".jpg",".png",".doc",".docx",".mp3",".mp4"}:
        ev.append("Executable header with document/media extension (review)")
    if re.search(r"(?i)\.(pdf|jpg|png|docx|txt)\.(exe|scr|bat|cmd|ps1|js|vbs|lnk)$",p.name):
        ev.append("Double extension hides an executable type")
    text_sample=sample
    if sample.startswith((b"\xff\xfe",b"\xfe\xff")):
        text_sample=sample.decode("utf-16","replace").encode("utf-8")
    if ext in {".ps1",".bat",".cmd",".sh",".py",".js",".vbs",".hta",".txt"} or kind.startswith(("Script","Text")):
        for label,pat in SUSPICIOUS.items():
            if pat.search(text_sample):
                advisory=kind=="Text-like data" and ext in {".yaml",".yml",".md",".rst",".json",".toml",".txt"}
                ev.append(("Advisory: " if advisory else "")+label+" (context only; can be legitimate)")
    if privacy and os.name!="nt":
        if (p.name in {".env","id_rsa","id_ed25519","credentials.json"} or ext in {".key",".pem",".kdbx"}) and mode & 0o007:
            ev.append("Privacy review: name suggests sensitive material and other users have permission bits")
        if mode & 0o002 and mode & 0o111:
            ev.append("Privacy review: executable is world-writable")
    if len(sample)>=4096:
        counts=collections.Counter(sample)
        entropy=-sum((n/len(sample))*math.log2(n/len(sample)) for n in counts.values())
        if entropy>7.85 and kind.startswith(("Windows PE","DOS/Windows","ELF")):
            ev.append("Advisory: High sample entropy; may be packed/compressed (not a malware verdict)")
    return kind,ev
def inspect_file(p,engine,cancel,privacy=False,intel_db=None):
    p=abs_path(p)
    try:
        f,start=regular_open(p)
        with f:
            h=hashlib.sha256();sample=bytearray();total=0
            while True:
                check_cancel(cancel)
                b=f.read(BLOCK)
                if not b:break
                total+=len(b);h.update(b)
                if len(sample)<SAMPLE:sample.extend(b[:SAMPLE-len(sample)])
            sha=h.hexdigest()
            if total!=start.st_size or identity(os.fstat(f.fileno()))!=identity(start):
                return Finding(str(p),"incomplete",total,sha,evidence=["File changed while being read"],engine=engine.name)
            kind,ev=classify_sample(bytes(sample),p,start.st_mode,privacy)
            # Exact harmless test signature, distinguish it from real malware.
            if sha==EICAR_SHA and total==68:
                result=EngineResult("detected",SIGNATURES[sha]);conf=True
            else:
                result=engine.scan(f,cancel,total);conf=result.status=="detected"
            if identity(os.fstat(f.fileno()))!=identity(start) or identity(p.lstat())!=identity(start):
                return Finding(str(p),"incomplete",total,sha,kind,evidence=["File changed before the scan finished"],engine=engine.name)
            review_evidence=any(not item.startswith('Advisory: ') for item in ev) or (bool(result.detail) and result.status!='unavailable')
            if result.detail:ev.append(result.detail)
            if intel_db is not None:
                from .intel import matches
                for source,label,updated,provenance in matches(intel_db,sha):
                    review_evidence=True
                    ev.append(f"Local indicator match: {source} | {label} | Updated {updated[:10]} | {provenance}. Review only.")
                from .reviewed_intel import advisories
                for detail, requires_review in advisories(intel_db,sha):
                    review_evidence=review_evidence or requires_review
                    ev.append(detail)
            status=result.status
            if status=="unavailable":status="hash_only"
            if status in ("no_match","hash_only") and review_evidence:status="review"
            return Finding(str(p),status,total,sha,kind,result.label,ev,engine.name,conf,identity(start))
    except Cancelled:raise
    except (OSError,ValueError) as e:return Finding(str(p),"errors",evidence=[f"Cannot read file: {type(e).__name__}"])
def walk(root,cancel,include_mounts=False):
    root=abs_path(root)
    if os.name=="nt" and str(root).startswith("\\\\"):
        yield Finding(str(root),"skipped",evidence=["Network/UNC path refused; local volumes only"]);return
    try:s=root.lstat()
    except OSError as e:
        yield Finding(str(root),"errors",evidence=[type(e).__name__]);return
    if reparse(s):
        yield Finding(str(root),"skipped",evidence=["Symlink or reparse point"]);return
    if stat.S_ISREG(s.st_mode):yield root;return
    if not stat.S_ISDIR(s.st_mode):
        yield Finding(str(root),"skipped",evidence=["Not a regular file or directory"]);return
    rootdev=s.st_dev
    stack=[root]
    virtual=tuple(Path(x) for x in ("/proc","/sys","/dev","/run")) if os.name!="nt" else ()
    while stack:
        check_cancel(cancel);p=stack.pop()
        if is_under(p,STATE) or any(is_under(p,x) for x in virtual):
            yield Finding(str(p),"skipped",evidence=["Guard private storage or virtual system filesystem"]);continue
        try:
            st=p.lstat()
            if reparse(st):yield Finding(str(p),"skipped",evidence=["Link/reparse point"]);continue
            if not include_mounts and st.st_dev!=rootdev:
                yield Finding(str(p),"skipped",evidence=["Different filesystem; select that volume separately"]);continue
            if stat.S_ISREG(st.st_mode):yield p
            elif stat.S_ISDIR(st.st_mode):
                with os.scandir(p) as it:
                    for x in it:
                        check_cancel(cancel)
                        stack.append(Path(x.path))
            else:yield Finding(str(p),"skipped",evidence=["Special file, socket, FIFO or device"])
        except OSError as e:yield Finding(str(p),"errors",evidence=[type(e).__name__])
def quick_roots():
    return [p for p in (Path.home()/"Downloads",Path.home()/"Desktop",Path.home()/"Documents") if p.exists()] or [Path.home()]
def full_roots():
    if os.name=="nt":
        import ctypes
        # DRIVE_FIXED=3 and DRIVE_REMOVABLE=2. Never scan network drives.
        mask=ctypes.windll.kernel32.GetLogicalDrives()
        return [Path(f"{chr(65+i)}:\\") for i in range(26) if mask & (1<<i) and ctypes.windll.kernel32.GetDriveTypeW(f"{chr(65+i)}:\\") in (2,3)]
    return [Path("/")]
def scan(roots,engine,cancel,emit,privacy=False,include_mounts=False):
    summary=summary_counter();begin=now()
    from . import intel
    try:
        with intel.snapshot() as intel_db:
            for root in roots:
                for entry in walk(root,cancel,include_mounts):
                    check_cancel(cancel)
                    item=entry if isinstance(entry,Finding) else inspect_file(entry,engine,cancel,privacy,intel_db)
                    summary[item.status]=summary.get(item.status,0)+1
                    if item.status not in ("skipped","errors"):summary["files"]+=1;summary["bytes"]+=item.size
                    emit(item,summary.copy())
    except Cancelled:
        return {"started":begin,"finished":now(),"cancelled":True,"engine":engine.name,"counts":summary}
    return {"started":begin,"finished":now(),"cancelled":False,"engine":engine.name,"counts":summary}
def ensure_private_dir(p):
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=p.lstat()
    if reparse(s) or not stat.S_ISDIR(s.st_mode):raise ValueError("Private storage is not a regular directory")
    if os.name!="nt":
        if s.st_uid!=os.geteuid() or s.st_mode & 0o077:raise ValueError("Private storage must be owned by this user and mode 0700")
    return p
def atomic_json(p,obj):
    tmp=p.with_name(p.name+"."+uuid.uuid4().hex+".tmp")
    try:
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:json.dump(obj,f,ensure_ascii=True,indent=2);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if tmp.exists():tmp.unlink()
def read_history():
    p=STATE/"history.json"
    try:
        ensure_private_dir(STATE)
        if p.is_symlink():return []
        data=json.loads(p.read_text(encoding="utf-8"))
        return data[-50:] if isinstance(data,list) else []
    except (OSError,ValueError):return []
def record_history(summary):
    ensure_private_dir(STATE)
    atomic_json(STATE/"history.json",(read_history()+[summary])[-50:])
def _windows_token_access():
    """Query the process access token, not account-group membership."""
    import ctypes
    from ctypes import wintypes
    adv=ctypes.WinDLL("advapi32",use_last_error=True)
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.GetCurrentProcess.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    adv.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    token=wintypes.HANDLE()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(),8,ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        vals=[]
        for kind in (20,18): # TokenElevation and TokenElevationType
            value=wintypes.DWORD();needed=wintypes.DWORD()
            if not adv.GetTokenInformation(token,kind,ctypes.byref(value),ctypes.sizeof(value),ctypes.byref(needed)) or needed.value!=ctypes.sizeof(value):
                raise ctypes.WinError(ctypes.get_last_error())
            vals.append(value.value)
        return tuple(vals)
    finally:kernel.CloseHandle(token)

def access_mode():
    if os.name!="nt":return "elevated" if os.geteuid()==0 else "normal"
    try:
        enabled,kind=_windows_token_access()
        if enabled==1 and kind in (1,2):return "elevated"
        if enabled==0 and kind==3:return "admin_limited"
        if enabled==0 and kind==1:return "normal"
    except (OSError,ValueError,AttributeError):pass
    return "unknown"

def elevated():
    # Unknown must inhibit sensitive changes; it never grants authority.
    return access_mode() in ("elevated","unknown")

def verified_elevated():
    return access_mode()=="elevated"

def access_description(mode=None):
    mode=access_mode() if mode is None else mode
    return {
        "elevated":"Elevated session: local scans can read what this session permits. Guard disables quarantine, purge and per-user update installation in elevated sessions. Reopen normally for these actions.",
        "admin_limited":"Administrator account, normal app session (UAC). Guard can scan accessible files, quarantine eligible findings and update normally. Defender command-line operations require a separate elevated session.",
        "normal":"Normal user session: Guard scans files your account can read. Protected paths may be skipped. Per-user protection, updates and eligible quarantine do not require administrator rights.",
        "unknown":"Access mode could not be verified. Scanning readable files is available, but sensitive changes and privileged Defender commands are blocked."
    }.get(mode,"Access mode unknown.")

def safe_personal(p):
    p=abs_path(p)
    # Quarantine only ordinary files in standard user data paths. Explicit
    # scanning may be wider, but system file moves are not supported.
    roots=[Path.home()/x for x in ("Downloads","Desktop","Documents")]
    if not any(is_under(p,r) and p!=r for r in roots):
        raise ValueError("Only ordinary files under your Downloads, Desktop or Documents may be quarantined")
    if elevated():raise ValueError("Do not quarantine while elevated")
    for x in (p,*p.parents):
        try:s=x.lstat()
        except FileNotFoundError:
            if x==p:continue
            raise
        if reparse(s):raise ValueError("Linked/reparse path refused")
    return p
def quarantine_root():
    ensure_private_dir(STATE);return ensure_private_dir(STATE/"quarantine")
def hash_file(p):
    f,s=regular_open(p);h=hashlib.sha256()
    with f:
        while b:=f.read(BLOCK):h.update(b)
        if identity(os.fstat(f.fileno()))!=identity(s):raise ValueError("File changed while checking")
    return h.hexdigest(),s
def review_candidate(item):
    if item.status!="review" or item.confirmed or not item.sha256:return False
    signal_prefix=("Local indicator match:","Executable header with document", "Double extension hides", "powershell encoded command", "download then execute pattern", "PowerShell in-memory execution pattern")
    return any(ev.startswith(signal_prefix) for ev in item.evidence) or bool(item.signature and item.signature.lower().startswith(("heuristics.","pua.")))
def is_harmless_test(item):
    return item.sha256==EICAR_SHA or "eicar" in item.signature.lower()
def windows_owned_by_current_user(p):
    """Fail-closed ownership and DACL check for automatic remediation.
    Only owner, LocalSystem and Administrators may have write/delete grants.
    Unknown grant ACE layouts or null DACLs are refused."""
    if os.name!="nt":return False
    import ctypes
    from ctypes import wintypes
    a=ctypes.WinDLL("advapi32",use_last_error=True);k=ctypes.WinDLL("kernel32",use_last_error=True)
    get=a.GetNamedSecurityInfoW;get.argtypes=[wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p,ctypes.POINTER(ctypes.c_void_p)];get.restype=wintypes.DWORD
    op=a.OpenProcessToken;op.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)];op.restype=wintypes.BOOL
    tok=a.GetTokenInformation;tok.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)];tok.restype=wintypes.BOOL
    eq=a.EqualSid;eq.argtypes=[ctypes.c_void_p,ctypes.c_void_p];eq.restype=wintypes.BOOL
    convert=a.ConvertStringSidToSidW;convert.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_void_p)];convert.restype=wintypes.BOOL
    aclinfo=a.GetAclInformation;aclinfo.argtypes=[ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD];aclinfo.restype=wintypes.BOOL
    getace=a.GetAce;getace.argtypes=[ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p)];getace.restype=wintypes.BOOL
    k.GetCurrentProcess.restype=wintypes.HANDLE;k.LocalFree.argtypes=[ctypes.c_void_p];k.LocalFree.restype=ctypes.c_void_p;k.CloseHandle.argtypes=[wintypes.HANDLE];k.CloseHandle.restype=wintypes.BOOL
    owner=ctypes.c_void_p();sd=ctypes.c_void_p();dacl=ctypes.c_void_p();token=wintypes.HANDLE();trusted=[]
    try:
        if get(str(p),1,1|4,ctypes.byref(owner),None,ctypes.byref(dacl),None,ctypes.byref(sd))!=0 or not owner or not dacl:return False
        if not op(k.GetCurrentProcess(),8,ctypes.byref(token)):return False
        needed=wintypes.DWORD();tok(token,1,None,0,ctypes.byref(needed))
        if not 0<needed.value<=65536:return False
        buf=ctypes.create_string_buffer(needed.value)
        if not tok(token,1,buf,needed,ctypes.byref(needed)):return False
        sid=ctypes.cast(buf,ctypes.POINTER(ctypes.c_void_p))[0]
        if not eq(owner,sid):return False
        for label in ('S-1-5-18','S-1-5-32-544'):
            ptr=ctypes.c_void_p()
            if not convert(label,ctypes.byref(ptr)):return False
            trusted.append(ptr)
        # ACL_SIZE_INFORMATION: AceCount, bytes in use, bytes free.
        info=(wintypes.DWORD*3)()
        if not aclinfo(dacl,ctypes.byref(info),ctypes.sizeof(info),2) or not 1<=info[0]<=1024:return False
        write_mask=0x10000000|0x40000000|0x00010000|0x00040000|0x00080000|0x2|0x4|0x10|0x40|0x100
        for idx in range(info[0]):
            ace=ctypes.c_void_p()
            if not getace(dacl,idx,ctypes.byref(ace)) or not ace:return False
            head=ctypes.string_at(ace,4);typ,flags,length=struct.unpack('<BBH',head)
            if flags&0x8:continue # inherit-only, not an effective grant on this object
            if typ in (1,2,3,6,7,8,10,12,13,14,15,16,17,18,19):continue # deny/audit/integrity ACEs do not grant writes
            if typ!=0 or length<16:return False # unknown/object/callback grants: fail closed
            mask=struct.unpack('<I',ctypes.string_at(ace.value+4,4))[0]
            if mask&write_mask and not (eq(ctypes.c_void_p(ace.value+8),sid) or any(eq(ctypes.c_void_p(ace.value+8),x) for x in trusted)):return False
        return True
    finally:
        for ptr in trusted:k.LocalFree(ptr)
        if token:k.CloseHandle(token)
        if sd:k.LocalFree(sd)
def safe_automatic(p,roots):
    p=safe_personal(p)
    if not any(is_under(p,abs_path(r)) and p!=abs_path(r) for r in roots):raise ValueError("File is outside explicitly monitored folders")
    if any(x.name.startswith(".") for x in p.relative_to(Path.home()).parents if x.name) or p.name.startswith(".") or p.name.lower() in {"desktop.ini","thumbs.db","ntuser.dat","credentials.json","id_rsa","id_ed25519"} or p.suffix.lower() in {".key",".pem",".kdbx"}:raise ValueError("Hidden, system or sensitive personal file not auto-remediated")
    st=p.lstat()
    if reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError("Non-regular or linked file refused")
    if os.name=="nt":
        import ctypes
        if ctypes.windll.kernel32.GetDriveTypeW(p.anchor)!=3 or getattr(st,"st_file_attributes",0)&(0x2|0x4):raise ValueError("Non-fixed, hidden or system file refused")
        if not windows_owned_by_current_user(p):raise PermissionError("Windows ownership or private-write ACL could not be established")
        for a in p.parents:
            if a==Path.home():break
            if not windows_owned_by_current_user(a):raise PermissionError("Windows parent ownership or private-write ACL could not be established")
    else:
        if st.st_uid!=os.geteuid() or st.st_mode&0o022:raise PermissionError("Shared-writable or non-owned file refused")
        for a in p.parents:
            if a==Path.home():break
            ast=a.lstat()
            if ast.st_uid!=os.geteuid() or ast.st_mode&0o022:raise PermissionError("Shared-writable or non-owned parent refused")
    return p

def quarantine(item,*,allow_review=False,approved_roots=None):
    confirmed=item.confirmed and item.status=="detected" and bool(item.sha256)
    review=allow_review and review_candidate(item)
    if not confirmed and not review:raise ValueError("A confirmed detection or opted-in eligible review signal is required")
    if allow_review and approved_roots is None:raise ValueError("Review isolation needs explicit monitored-folder approval")
    if approved_roots is not None:
        if is_harmless_test(item):raise ValueError("Harmless EICAR test is never automatically remediated")
        safe_automatic(item.path,approved_roots)
    p=safe_personal(item.path);digest,st=hash_file(p)
    if digest!=item.sha256 or identity(st)!=item.file_id or st.st_nlink!=1:raise ValueError("File changed or has additional hard links; scan it again")
    q=quarantine_root()/uuid.uuid4().hex;q.mkdir(mode=0o700)
    target=q/"payload.quarantine";meta=q/"metadata.json"
    data={"id":q.name,"original":str(p),"sha256":digest,"signature":item.signature,"created":now(),"status":"pending","mode":stat.S_IMODE(st.st_mode),"confirmed":confirmed,"assessment":"confirmed" if confirmed else "review","harmless_test":is_harmless_test(item),"engine":item.engine}
    atomic_json(meta,data)
    if q.stat().st_dev!=st.st_dev:raise ValueError("Different filesystem; no file moved. Cross-volume quarantine is intentionally unsupported")
    # Require exact source identity immediately before the single atomic move.
    safe_personal(p)
    if approved_roots is not None:safe_automatic(p,approved_roots)
    if identity(p.lstat())!=identity(st):raise ValueError("Source changed; no move attempted")
    with pin_parents(p,True) as srcfd, pin_parents(target,True) as dstfd:
        st_now=os.stat(p.name,dir_fd=srcfd,follow_symlinks=False) if srcfd is not None else p.lstat()
        if identity(st_now)!=identity(st):raise ValueError("Source changed at pinned location")
        if srcfd is not None:os.rename(p.name,target.name,src_dir_fd=srcfd,dst_dir_fd=dstfd)
        else:os.rename(p,target)
    try:
        moved_sha,moved=hash_file(target)
        if moved_sha!=digest or (moved.st_dev,moved.st_ino)!=(st.st_dev,st.st_ino):raise ValueError("Moved object changed; preserved for manual recovery")
        if os.name!="nt":target.chmod(0o600)
        data["status"]="quarantined";atomic_json(meta,data);return data
    except BaseException:
        data["status"]="needs-review";atomic_json(meta,data);raise
def quarantine_items():
    try:root=quarantine_root()
    except (OSError,ValueError):return []
    results=[]
    for q in root.iterdir():
        try:
            if reparse(q.lstat()) or not q.is_dir():continue
            m=q/"metadata.json"
            if m.is_symlink():continue
            d=json.loads(m.read_text(encoding="utf-8"))
            if d.get("id")==q.name:results.append(d)
        except (OSError,ValueError):continue
    return results
def restore(qid):
    if not re.fullmatch(r"[a-f0-9]{32}",qid):raise ValueError("Invalid quarantine ID")
    q=quarantine_root()/qid
    if reparse(q.lstat()) or not q.is_dir():raise ValueError("Invalid quarantine item")
    m=q/"metadata.json"
    if reparse(m.lstat()):raise ValueError("Invalid metadata")
    d=json.loads(m.read_text(encoding="utf-8"))
    if d.get("id")!=qid or d.get("status")!="quarantined":raise ValueError("Item not eligible for automatic restore; retain for review")
    src=q/"payload.quarantine";dst=safe_personal(d["original"])
    digest,st=hash_file(src)
    if digest!=d["sha256"]:raise ValueError("Stored file digest differs; retained for review")
    if dst.exists() or dst.is_symlink():raise FileExistsError("Original path exists; never overwritten")
    # hard-link creates destination exclusively, atomically refusing collision.
    # No delete/overwrite of user data. Remove only own quarantine link after verification.
    with pin_parents(src,True) as srcfd,pin_parents(dst,True) as dstfd:
        st_now=os.stat(src.name,dir_fd=srcfd,follow_symlinks=False) if srcfd is not None else src.lstat()
        if identity(st_now)!=identity(st):raise ValueError("Stored file changed before restore")
        if srcfd is not None:os.link(src.name,dst.name,src_dir_fd=srcfd,dst_dir_fd=dstfd,follow_symlinks=False)
        else:os.link(src,dst)
    if hash_file(dst)[0]!=digest:raise ValueError("Restore verification failed; copies retained")
    if os.name!="nt":dst.chmod(d["mode"] & 0o777)
    src.unlink()
    d["status"]="restored";d["restored"]=now();atomic_json(m,d);return d

def purge(qid):
    """Permanently remove only an explicitly selected confirmed quarantined payload.
    No overwrite or secure physical erasure claim. Retain the audit metadata."""
    if elevated():raise ValueError("Do not purge while elevated")
    if not re.fullmatch(r"[a-f0-9]{32}",qid):raise ValueError("Invalid quarantine ID")
    q=quarantine_root()/qid
    if reparse(q.lstat()) or not q.is_dir():raise ValueError("Invalid quarantine item")
    ensure_private_dir(q)
    if os.name=="nt" and not windows_owned_by_current_user(q):raise PermissionError("Quarantine directory ownership/ACL refused")
    m=q/"metadata.json"; mf,ms=regular_open(m)
    with mf:
        if ms.st_size>65536:raise ValueError("Invalid quarantine metadata")
        d=json.load(mf)
    if d.get("id")!=qid or d.get("status")!="quarantined" or d.get("confirmed") is not True or d.get("assessment")!="confirmed" or d.get("harmless_test") or d.get("sha256")==EICAR_SHA or "eicar" in str(d.get("signature","")).lower():raise ValueError("Only confirmed real engine detections in quarantine may be permanently purged")
    src=q/"payload.quarantine";digest,st=hash_file(src)
    if os.name=="nt" and not windows_owned_by_current_user(src):raise PermissionError("Quarantine payload ownership/ACL refused")
    if digest!=d.get("sha256") or st.st_nlink!=1:raise ValueError("Quarantine payload changed or linked; retained for review")
    with pin_parents(src,True) as fd:
        st_now=os.stat(src.name,dir_fd=fd,follow_symlinks=False) if fd is not None else src.lstat()
        if identity(st_now)!=identity(st):raise ValueError("Quarantine payload changed at pinned location")
        if fd is not None:os.unlink(src.name,dir_fd=fd)
        else:src.unlink()
    d["status"]="purged";d["purged"]=now();atomic_json(m,d);return d

def defender_binary():
    if os.name!="nt":return None
    platform_dir=Path(os.environ.get("ProgramData",r"C:\ProgramData"))/"Microsoft"/"Windows Defender"/"Platform"
    candidates=[]
    try:
        # Official platform layout; compare numeric version components.
        for p in platform_dir.iterdir():
            if re.fullmatch(r"[0-9]+(?:[.-][0-9]+)+",p.name) and not reparse(p.lstat()):
                q=p/"MpCmdRun.exe"
                if q.is_file() and not reparse(q.lstat()):candidates.append((tuple(int(x) for x in re.findall(r"\d+",p.name)),q))
    except OSError:pass
    if candidates:return str(max(candidates,key=lambda x:x[0])[1])
    q=Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Windows Defender"/"MpCmdRun.exe"
    return str(q) if q.is_file() else None
# Read-only Windows Defender integration. Guard is an additional local scan/monitor
# layer, never a Windows Security Center antivirus replacement.
DEFENDER_STATUS_COMMAND = (
    "$ErrorActionPreference='Stop'; "
    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
    "Get-MpComputerStatus | Select-Object AMRunningMode,AMServiceEnabled,"
    "AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,"
    "AntivirusSignatureAge,IsTamperProtected | ConvertTo-Json -Compress"
)
def parse_defender_status(data):
    """Distinguish a reported disabled protection from missing or invalid data."""
    if not isinstance(data,dict):
        return {"available":False,"detail":"Defender status unavailable"}
    def boolean(key):
        value=data.get(key)
        return value if type(value) is bool else None
    enabled,realtime,service,tamper=(boolean(key) for key in
        ("AntivirusEnabled","RealTimeProtectionEnabled","AMServiceEnabled","IsTamperProtected"))
    value=data.get("AMRunningMode")
    modes={"normal":"Normal (active)","passive":"Passive","edr block mode":"EDR Block Mode","sxs passive mode":"SxS Passive Mode"}
    mode=modes.get(value.strip().lower()) if isinstance(value,str) else None
    if mode is None and all(x is None for x in (enabled,realtime,service)):
        return {"available":False,"detail":"Defender status unavailable"}
    age=data.get("AntivirusSignatureAge")
    if type(age) is not int or not 0<=age<=36500:age=None
    version=data.get("AntivirusSignatureVersion")
    if not isinstance(version,str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,6}",version) or len(version)>64:version=None
    return {"available":True,"enabled":enabled,"realtime":realtime,"service":service,
            "tamper_protected":tamper,"mode":mode,"version":version,"age_days":age}
def defender_status():
    if os.name!="nt":return {"available":False,"detail":"Windows only"}
    exe=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    try:
        # Fixed, noninteractive read-only command: no preferences, services, exclusions,
        # registration or scan invocations. Missing fields are unknown, not false.
        r=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",DEFENDER_STATUS_COMMAND],
                         capture_output=True,timeout=12,creationflags=process_flags())
        if r.returncode:return {"available":False,"detail":"Defender status unavailable"}
        return parse_defender_status(json.loads(r.stdout.decode("utf-8-sig",errors="strict")))
    except (OSError,ValueError,subprocess.SubprocessError):return {"available":False,"detail":"Defender status unavailable"}
def defender_status_text(status):
    prefix="Microsoft Defender · "
    if not status.get("available"):
        return prefix+"status unavailable; verify in Windows Security. Guard does not replace Defender."
    def state(key):
        value=status.get(key)
        return "on" if value is True else "off" if value is False else "unknown"
    mode=status.get("mode") or "unknown"
    age=status.get("age_days")
    definitions="unknown" if age is None else f"{age} day(s) old"
    text=prefix+f"mode {mode} · antivirus {state('enabled')} · real-time {state('realtime')} · definitions {definitions}"
    if status.get("service") is not None:text+=" · service "+state("service")
    if status.get("tamper_protected") is not None:text+=" · tamper protection "+state("tamper_protected")
    active=(mode=="Normal (active)" and status.get("enabled") is True
            and status.get("realtime") is True and status.get("service") is True)
    return text+(". Defender reports active real-time protection; Guard can run alongside independently."
                 if active else ". Active real-time protection not confirmed; verify in Windows Security. Guard does not replace Defender.")
def interpret_defender(code):
    if code==0:return "completed — Defender returned 0; this is not a per-file clean verdict"
    if code==2:return "review — detection, action-required or scan error; consult Defender output"
    return "incomplete — Defender error or unsupported permission/configuration"
def defender_custom_scan(path):
    if os.name!="nt":raise ValueError("Microsoft Defender is Windows-only")
    if not verified_elevated():raise PermissionError("Microsoft documents that MpCmdRun requires an elevated Command Prompt. Reopen Guard manually as administrator for this explicit scan; Guard will not elevate itself.")
    exe=defender_binary()
    if not exe:raise FileNotFoundError("Official Microsoft Defender command not found")
    p=abs_path(path)
    if str(p).startswith("\\"):raise ValueError("UNC/network paths are not supported")
    import ctypes
    if ctypes.windll.kernel32.GetDriveTypeW(p.anchor) not in (2,3):raise ValueError("Select a local fixed or removable volume")
    for x in (p,*p.parents):
        if reparse(x.lstat()):raise ValueError("Linked/reparse path refused")
    if not (p.is_dir() or p.is_file()):raise ValueError("Select an existing file or folder")
    # Documented custom scan flag, no remediation. It is not possible to
    # guarantee how the independently active Defender real-time service behaves.
    # Do not cancel arbitrary existing Defender scans or change its settings.
    r=subprocess.run([exe,"-Scan","-ScanType","3","-File",str(p),"-DisableRemediation"],
                     capture_output=True,creationflags=process_flags())
    return {"result":interpret_defender(r.returncode),"returncode":r.returncode,
            "output":safe_display((r.stdout+r.stderr).decode("utf-8","replace"))[-8000:],
            "note":"Defender's existing policy controls cloud/sample submission and real-time responses; Guard itself never uploads files. Exit code 2 is ambiguous, not a confirmed malware verdict."}


def defender_update(cancel):
    """Official Microsoft security intelligence update; never changes policy."""
    if os.name!="nt":return False,"Microsoft Defender updates are Windows-only."
    if not verified_elevated():return False,"Reopen Guard manually as administrator for this explicit Defender definition update."
    exe=defender_binary()
    if not exe:return False,"Microsoft Defender updater not found."
    try:
        with subprocess.Popen([exe,"-SignatureUpdate"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=process_flags()) as proc:
            end=time.monotonic()+300
            while True:
                if cancel.is_set() or time.monotonic()>=end:
                    proc.kill();proc.communicate();return False,"Update client stopped; Microsoft service may still finish its own operation."
                try:out,_=proc.communicate(timeout=.5);break
                except subprocess.TimeoutExpired:continue
            return proc.returncode==0,safe_display(out.decode("utf-8","replace"))[-2000:] or f"Defender updater exit {proc.returncode}"
    except OSError as e:return False,f"Defender updater could not start: {type(e).__name__}"
