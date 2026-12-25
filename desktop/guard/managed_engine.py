"""Install the exact official ClamAV executable distribution in Guard's private
per-user directory, without a system install, PATH changes, or a service.
Publisher hashes and extracted member digests were independently pinned.
The vendor's user-consented freshclam initializes signed virus definitions.
"""
from __future__ import annotations
import contextlib, hashlib, json, os, platform, re, shutil, stat, subprocess, tarfile, tempfile, time, zipfile
from pathlib import Path, PurePosixPath
from . import core, updates

VERSION="1.5.5"
VENDOR="https://github.com/Cisco-Talos/clamav/releases/download/clamav-"+VERSION+"/"
HOSTS=("github.com","release-assets.githubusercontent.com","objects.githubusercontent.com")
MANIFEST=Path(__file__).parent/"assets"/("managed-clamav-"+VERSION+".json")
MAX_DOWNLOAD_TIME=900
MAX_REFRESH_TIME=1800

def platform_key():
    if platform.machine().lower() not in ("x86_64","amd64"):return None
    return "windows-x64" if os.name=="nt" else "linux-x64" if platform.system()=="Linux" else None

def package(key=None):
    key=key or platform_key()
    if not key:raise ValueError("Managed ClamAV is available for Windows and Linux x64; use a trusted OS engine on other architectures.")
    return json.loads(MANIFEST.read_text(encoding="utf-8"))[key]

def root():return core.STATE/"managed-clamav"
def install_dir():return root()/("engine-"+VERSION)
def database_dir():return root()/"definitions"

def private_dir(p):
    p=core.abs_path(p)
    for a in (p,*p.parents):
        if a.exists() or a.is_symlink():
            st=a.lstat()
            if core.reparse(st) or not stat.S_ISDIR(st.st_mode):raise ValueError("Unsafe linked engine directory.")
    return core.ensure_private_dir(p)

def child(rootdir,name):
    q=PurePosixPath(name)
    if q.is_absolute() or not q.parts or any(x in (".","..") or "\\" in x or ":" in x for x in q.parts):
        raise ValueError("Invalid pinned package member.")
    return rootdir.joinpath(*q.parts)

def checked_digest(p,record):
    digest,s=core.hash_file(p)
    if digest!=record["sha256"] or s.st_size!=record["size"]:raise ValueError("Managed engine member is modified: "+p.name)

def verify_tree(directory,pkg):
    if not directory.is_dir() or core.reparse(directory.lstat()):raise ValueError("Managed engine not installed.")
    expected=set(pkg["files"])
    found=set()
    for current,dirs,files in os.walk(directory,followlinks=False):
        for d in dirs:
            if core.reparse((Path(current)/d).lstat()):raise ValueError("Unexpected linked engine directory.")
        for n in files:found.add((Path(current)/n).relative_to(directory).as_posix())
    if found!=expected:raise ValueError("Managed engine contents do not match the pinned distribution.")
    for name,r in pkg["files"].items():
        p=child(directory,name)
        if "link" in r:
            if not p.is_symlink() or os.readlink(p)!=r["link"]:raise ValueError("Managed library link changed.")
            dest=p.parent/r["link"]
            if dest.relative_to(directory).as_posix() not in expected or not dest.exists():raise ValueError("Managed library link unavailable.")
        else:checked_digest(p,r)
    return directory

def copy_verified(src,dst,r,cancel):
    dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    total=0;h=hashlib.sha256()
    with dst.open("xb") as out:
        while True:
            core.check_cancel(cancel);b=src.read(1024*1024)
            if not b:break
            total+=len(b)
            if total>r["size"]:raise ValueError("Oversized pinned package member.")
            h.update(b);out.write(b)
    if total!=r["size"] or h.hexdigest()!=r["sha256"]:raise ValueError("Pinned member digest mismatch.")
    if os.name!="nt":dst.chmod(0o700 if r.get("executable") else 0o600)

def download(pkg,destination,cancel,progress,opener=updates.open_https):
    end=time.monotonic()+MAX_DOWNLOAD_TIME;h=hashlib.sha256();n=0;last=0.
    with destination.open("xb") as out,opener(VENDOR+pkg["name"],HOSTS) as res:
        while True:
            core.check_cancel(cancel)
            if time.monotonic()>end:raise ValueError("Official engine download timed out.")
            b=res.read(1024*1024)
            if not b:break
            n+=len(b)
            if n>pkg["size"]:raise ValueError("Official engine archive exceeds pinned size.")
            h.update(b);out.write(b)
            if time.monotonic()-last>.5:
                progress("Downloading verified engine: "+str(n*100//pkg["size"])+"%");last=time.monotonic()
        out.flush();os.fsync(out.fileno())
    if n!=pkg["size"] or h.hexdigest()!=pkg["sha256"]:raise ValueError("Official ClamAV package failed its pinned SHA-256 verification.")
    checked_digest(destination,pkg)

@contextlib.contextmanager
def deb_data(archive):
    # The pinned vendor .deb is an ar archive with a data.tar.gz member.
    # No system dpkg install, privileges, maintainer scripts or shell needed.
    with archive.open("rb") as f:
        if f.read(8)!=b"!<arch>\n":raise ValueError("Invalid official Debian archive.")
        while True:
            header=f.read(60)
            if len(header)!=60 or header[-2:]!=b"\x60\n":raise ValueError("Invalid Debian archive header.")
            name=header[:16].decode("ascii").strip().rstrip("/")
            size=int(header[48:58].decode("ascii").strip())
            if not 0<size<=archive.stat().st_size:raise ValueError("Invalid Debian member size.")
            if name=="data.tar.gz":
                with tarfile.open(fileobj=f,mode="r|gz") as t:yield t
                return
            f.seek(size+(size%2),1)

def unpack(archive,dest,pkg,cancel):
    checked_digest(archive,pkg)
    dest.mkdir(mode=0o700)
    found=set()
    by_source={r["source"]:(n,r) for n,r in pkg["files"].items()}
    if pkg["name"].endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.filename not in by_source:continue
                name,r=by_source[info.filename]
                if name in found or info.is_dir() or stat.S_ISLNK(info.external_attr>>16):raise ValueError("Unexpected pinned ZIP member.")
                destfile=child(dest,name)
                with z.open(info) as f:copy_verified(f,destfile,r,cancel)
                found.add(name)
    else:
        with deb_data(archive) as tar:
            for info in tar:
                core.check_cancel(cancel)
                if info.name not in by_source:continue
                name,r=by_source[info.name]
                if name in found:raise ValueError("Duplicate pinned tar member.")
                if "link" in r:
                    if not info.issym() or info.linkname!=r["link"]:raise ValueError("Unexpected pinned library link.")
                else:
                    if not info.isfile():raise ValueError("Unexpected pinned tar file.")
                    with tar.extractfile(info) as f:copy_verified(f,child(dest,name),r,cancel)
                found.add(name)
        for name,r in pkg["files"].items():
            if "link" not in r:continue
            p=child(dest,name);p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            if "/" in r["link"] or r["link"] in (".",".."):raise ValueError("Unsafe pinned library link.")
            p.symlink_to(r["link"])
    if found!=set(pkg["files"]):raise ValueError("Official engine package missing pinned members.")
    verify_tree(dest,pkg)

def environment(directory, key=None):
    key=key or platform_key();env=dict(os.environ)
    env.pop("LD_PRELOAD",None);env.pop("LD_LIBRARY_PATH_ORIG",None)
    if key=="linux-x64":
        env["LD_LIBRARY_PATH"]=str(directory/"lib")
        env["CVD_CERTS_DIR"]=str(directory/"etc/certs")
        env["PATH"]="/usr/bin:/bin"
    else:
        env.pop("LD_LIBRARY_PATH",None)
        env["CVD_CERTS_DIR"]=str(directory/"certs")
        system=Path(os.environ.get("SystemRoot",r"C:\Windows"))
        env["PATH"]=os.pathsep.join(map(str,(directory,system/"System32",system)))
    return env

def defs_available():
    d=database_dir()
    if not d.is_dir() or core.reparse(d.lstat()):return False
    # Freshclam writes verified main and daily CVD/CLD; no untrusted imported
    # signatures are loaded by the managed engine.
    allowed={"freshclam.dat"}|{n+"."+ext+suffix for n in ("main","daily","bytecode") for ext in ("cvd","cld") for suffix in ("",".sign")}
    for p in d.iterdir():
        if (p.name not in allowed and not re.fullmatch(r"(?:main|daily|bytecode)-[0-9]{1,10}\.(?:cvd|cld)\.sign",p.name)) or core.reparse(p.lstat()) or not p.is_file():return False
    return all(any((d/(n+"."+ext)).is_file() and (d/(n+"."+ext)).stat().st_size>0 for ext in ("cvd","cld")) for n in ("main","daily"))

def engine():
    if core.elevated() or not platform_key():return None
    try:
        pkg=package()
        if not defs_available():return None
        d=verify_tree(install_dir(),pkg)
        return core.CliEngine(d/pkg["bin"],database=database_dir(),env=environment(d),managed=True)
    except (OSError,ValueError,subprocess.SubprocessError):return None

def execute_refresh(directory,pkg,cancel,progress):
    d=private_dir(database_dir())
    cfg=root()/"freshclam.conf"
    fd,tmp=tempfile.mkstemp(prefix=".freshclam-",dir=root())
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write("DatabaseMirror database.clamav.net\nChecks 12\nTestDatabases yes\n")
        os.replace(tmp,cfg)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    progress("Downloading and validating official malware definitions…")
    env=environment(directory)
    with subprocess.Popen([str(directory/pkg["freshclam"]),"--config-file="+str(cfg),"--datadir="+str(d),"--stdout"],
            cwd=directory,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=core.process_flags()) as proc:
        end=time.monotonic()+MAX_REFRESH_TIME
        while True:
            if cancel.is_set() or time.monotonic()>end:
                proc.kill();proc.communicate()
                if cancel.is_set():raise core.Cancelled()
                raise ValueError("Official definition refresh timed out.")
            try:out,_=proc.communicate(timeout=.5);break
            except subprocess.TimeoutExpired:continue
        if proc.returncode:
            raise ValueError("ClamAV definition update requires attention: "+core.safe_display(out.decode("utf-8","replace"))[-600:])
    if not defs_available():raise ValueError("Official signatures are not yet ready. Retry definition setup.")
    progress("Qualifying installed scanning engine with a harmless fixture…")
    eng=core.CliEngine(directory/pkg["bin"],database=d,env=env,managed=True)
    return "Malware engine ready: "+eng.version+". Official definitions verified by FreshClam and a harmless local scan passed."

def setup(cancel,progress=lambda _s:None):
    if core.elevated():raise ValueError("Close Guard and reopen normally before installing the per-user engine; no elevation is needed.")
    pkg=package()
    private_dir(core.STATE);base=private_dir(root())
    # Refuse to overwrite an existing installation or execute on a linked path.
    lock=base/"setup.lock"
    try:fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    except FileExistsError:raise ValueError("An engine setup may already be running. Close the other instance first.") from None
    os.close(fd)
    try:
        dest=install_dir()
        if not dest.exists():
            if shutil.disk_usage(base).free < pkg["size"]+sum(r.get("size",0) for r in pkg["files"].values())+1024*1024*1024:
                raise ValueError("Allow at least 1.5 GB free for engine and definitions.")
            with tempfile.TemporaryDirectory(prefix="setup-",dir=base) as tmp:
                tmp=Path(tmp);archive=tmp/pkg["name"]
                download(pkg,archive,cancel,progress)
                progress("Installing only verified engine files…")
                unpack(archive,tmp/"engine",pkg,cancel)
                core.check_cancel(cancel)
                if dest.exists() or dest.is_symlink():raise ValueError("Engine location changed during setup.")
                os.replace(tmp/"engine",dest)
        verify_tree(dest,pkg)
        # Keep the verified engine even if a network/CDN failure blocks the
        # first database refresh; the same action resumes definitions only.
        return execute_refresh(dest,pkg,cancel,progress)
    finally:lock.unlink(missing_ok=True)
