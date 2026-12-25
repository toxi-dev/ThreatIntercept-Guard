"""Read-only process observations. Never inspect command lines or process memory.

Snapshots and observations live in RAM. File inspection is a local action
selected explicitly or authorized for a bounded protection session. It hashes
the current named executable, not process memory.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json, os, re, stat, subprocess, time, threading
from pathlib import Path
from . import core, intel

MAX_PROCESSES=1024
MAX_EXECUTABLE=100*1024*1024
READ_SECONDS=20
MAX_TEXT=32768

@dataclass(frozen=True)
class Process:
    pid:int
    parent:int|None
    name:str
    start:str|None
    image:str|None
    cpu_seconds:float|None
    rss:int|None
    # Linux device/inode from /proc/pid/exe; not an extra file read.
    image_identity:tuple[int,int]|None=None

    @property
    def key(self):
        return (self.pid,self.start) if self.start else None

@dataclass(frozen=True)
class Snapshot:
    at:float
    rows:tuple[Process,...]
    truncated:bool
    failures:int=0

def _read_stat(p:Path):
    with p.open('rb') as f:
        line=f.read(MAX_TEXT+1)
    if len(line)>MAX_TEXT:raise ValueError('Process metadata too large')
    return parse_linux_stat(line.decode('utf-8','replace'))

def parse_linux_stat(line:str,clock_ticks:int|None=None,pagesize:int|None=None):
    """Linux proc_pid_stat(5): comm is parenthesized and can contain ')'."""
    first=line.find(' (')
    close=line.rfind(') ')
    if first<1 or close<=first+1:raise ValueError('Bad stat row')
    pid=int(line[:first]);name=line[first+2:close]
    fields=line[close+2:].split()
    if len(fields)<22:raise ValueError('Truncated stat row')
    ticks=clock_ticks or os.sysconf('SC_CLK_TCK')
    page=pagesize or os.sysconf('SC_PAGE_SIZE')
    start=int(fields[19]);parent=int(fields[1]);cpu=(int(fields[11])+int(fields[12]))/ticks;rss=max(0,int(fields[21]))*page
    if pid<1 or start<0 or parent<0 or cpu<0:raise ValueError('Invalid stat fields')
    return Process(pid,parent,name,str(start),None,cpu,rss)

def _linux_one(pid:int,proc:Path=Path('/proc')):
    base=proc/str(pid)
    row=_read_stat(base/'stat')
    if row.pid!=pid:raise ValueError('Mismatched PID')
    image=None;ident=None
    try:
        # This documented proc symlink identifies the executable; it is never
        # opened for content. Only the selected, normal filesystem path is read.
        p=os.readlink(base/'exe')
        st=(base/'exe').stat()
        if p.startswith('/') and not p.endswith(' (deleted)') and len(p)<=MAX_TEXT and stat.S_ISREG(st.st_mode):
            image=p;ident=(st.st_dev,st.st_ino)
    except OSError:pass
    again=_read_stat(base/'stat')
    if again.key!=row.key:raise ValueError('Process identity changed')
    if image is not None:
        try:
            st=(base/'exe').stat()
            if os.readlink(base/'exe')!=image or (st.st_dev,st.st_ino)!=ident:raise ValueError('Executable changed')
        except OSError:raise ValueError('Executable became unavailable') from None
    return Process(row.pid,row.parent,row.name,row.start,image,row.cpu_seconds,row.rss,ident)

def _linux_snapshot(limit:int,proc:Path=Path('/proc'),deadline:float|None=None):
    rows=[];fails=0;attempts=0;truncated=False
    with os.scandir(proc) as entries:
        for entry in entries:
            if not entry.name.isascii() or not entry.name.isdecimal():continue
            if attempts>=limit or (deadline is not None and time.monotonic()>=deadline):truncated=True;break
            attempts+=1
            try:rows.append(_linux_one(int(entry.name),proc))
            except (OSError,ValueError,IndexError,OverflowError):fails+=1
    return Snapshot(time.monotonic(),tuple(sorted(rows,key=lambda x:x.pid)),truncated,fails)

# Explicit projected CIM properties: never request command lines, environment,
# credentials, memory content, handles, loaded modules or network traffic.
_WINDOWS_PROJECTION=('ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate,'
                     'KernelModeTime,UserModeTime,WorkingSetSize')
def _windows_query(limit:int,pid:int|None=None,timeout:float=12):
    query=f"Get-CimInstance -ClassName Win32_Process -Property {_WINDOWS_PROJECTION}"
    if pid is not None:
        if type(pid) is not int or not 1<=pid<=0xffffffff:raise ValueError('Invalid PID')
        query+=f" -Filter 'ProcessId={pid}'"
    script=("$ErrorActionPreference='Stop'; "
            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
            f"$rows=@({query} | Select-Object -First {limit+1} | ForEach-Object {{ "
            "[pscustomobject]@{pid=$_.ProcessId; parent=$_.ParentProcessId; name=$_.Name; "
            "image=$_.ExecutablePath; start=if($_.CreationDate){$_.CreationDate.ToUniversalTime().Ticks.ToString()}else{$null}; "
            "cpu=if($null -ne $_.KernelModeTime -and $null -ne $_.UserModeTime){"
            "([double]$_.KernelModeTime+[double]$_.UserModeTime)/10000000}else{$null}; "
            "rss=$_.WorkingSetSize} }); ConvertTo-Json -InputObject $rows -Compress -Depth 3")
    exe=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
    output=subprocess.run([str(exe),'-NoProfile','-NonInteractive','-Command',script],
                          capture_output=True,timeout=timeout,creationflags=core.process_flags(),check=True).stdout
    if len(output)>16*1024*1024:raise ValueError('Process metadata exceeded output bound')
    return parse_windows_rows(json.loads(output.decode('utf-8-sig')),limit)

def parse_windows_rows(data,limit:int):
    if not isinstance(data,list) or len(data)>limit+1:raise ValueError('Invalid process response')
    rows=[];fails=0
    def number(x,upper):
        return x if type(x) is int and 0<=x<=upper else None
    for d in data[:limit]:
        if not isinstance(d,dict):fails+=1;continue
        pid=number(d.get('pid'),0xffffffff)
        name=d.get('name')
        if pid is None or pid==0 or not isinstance(name,str) or not name or len(name)>MAX_TEXT:
            fails+=1;continue
        start=d.get('start')
        if not isinstance(start,str) or not re.fullmatch(r'[0-9]{1,20}',start):start=None
        image=d.get('image')
        if not isinstance(image,str) or not image or len(image)>MAX_TEXT:image=None
        cpu=d.get('cpu')
        if type(cpu) not in (int,float) or not 0<=cpu<10**13:cpu=None
        rss=number(d.get('rss'),2**63-1)
        rows.append(Process(pid,number(d.get('parent'),0xffffffff),name,start,image,cpu,rss))
    return Snapshot(time.monotonic(),tuple(sorted(rows,key=lambda x:x.pid)),len(data)>limit,fails)

def snapshot(limit:int=MAX_PROCESSES,*,budget_seconds:float|None=None):
    if type(limit) is not int or not 1<=limit<=MAX_PROCESSES:raise ValueError('Invalid process snapshot limit')
    if budget_seconds is not None and not 0<budget_seconds<=12:raise ValueError('Invalid observation budget')
    if os.name=='nt':return _windows_query(limit,timeout=budget_seconds or 12)
    if not Path('/proc').is_dir():raise ValueError('Linux procfs is unavailable')
    return _linux_snapshot(limit,deadline=time.monotonic()+budget_seconds if budget_seconds else None)

def read_process(pid:int,*,timeout:float=12):
    if type(pid) is not int or not 1<=pid<=0xffffffff:raise ValueError('Invalid process PID')
    if not 0<timeout<=12:raise ValueError('Invalid process query timeout')
    if os.name=='nt':
        rows=_windows_query(1,pid,timeout).rows
        if len(rows)!=1 or rows[0].pid!=pid:raise ValueError('Process unavailable')
        return rows[0]
    return _linux_one(pid)

def same_image(a:Process,b:Process):
    if not a.key or a.key!=b.key or not a.image or not b.image:return False
    if os.path.normcase(a.image)!=os.path.normcase(b.image):return False
    if a.image_identity is not None or b.image_identity is not None:
        if a.image_identity!=b.image_identity:return False
    return True

def observations(current:Snapshot,previous:Snapshot|None=None):
    """Adjacent observations only, no persistent fingerprinting or inferred intent."""
    old={x.key:x for x in previous.rows if x.key} if previous else {}
    previous_pids={x.pid for x in previous.rows} if previous else set()
    interval=current.at-previous.at if previous else 0
    results={}
    for row in current.rows:
        prior=old.get(row.key)
        events=[];cpu=None;rss_delta=None
        if row.start is None:events.append('Start identity unavailable')
        elif previous and prior is None:
            if row.pid in previous_pids:events.append('PID identity differs from prior snapshot')
            else:events.append('Newly observed (may have existed between samples)')
        if prior:
            if prior.image and row.image and not same_image(prior,row):events.append('Executable path or identity changed since previous sample')
            if prior.parent is not None and row.parent is not None and prior.parent!=row.parent:events.append('Parent PID changed since previous sample')
            if interval>0 and row.cpu_seconds is not None and prior.cpu_seconds is not None and row.cpu_seconds>=prior.cpu_seconds:
                cpu=100*(row.cpu_seconds-prior.cpu_seconds)/interval
            if row.rss is not None and prior.rss is not None:rss_delta=row.rss-prior.rss
        if row.image:
            if any(part.lower() in {'downloads','tmp','temp'} for part in re.split(r'[/\\]+',row.image)):
                events.append('Executable under download / temporary path (context only)')
        else:events.append('Executable path unavailable')
        results[row.pid]={'cpu_percent':cpu,'rss_delta':rss_delta,'events':events}
    return results

@dataclass(frozen=True)
class Assessment:
    status:str
    digest:str=''
    size:int=0
    evidence:tuple[str,...]=()
    engine:str=''
    signature:str=''
    file_id:tuple|None=None

def linux_mount_kind(path:Path,lines):
    """Find the most-specific mount entry without probing network paths."""
    chosen=None
    for line in lines:
        left,sep,right=line.partition(' - ')
        if not sep:continue
        fields=left.split();rest=right.split()
        if len(fields)<6 or len(rest)<3:continue
        mount=Path(re.sub(r"\\\\([0-7]{3})",lambda m:chr(int(m.group(1),8)),fields[4]))
        if not mount.is_absolute() or not core.is_under(path,mount):continue
        if chosen is None or len(mount.parts)>=len(chosen[0].parts):chosen=(mount,rest[0])
    return chosen

def linux_local_image(path:Path,lines):
    from .monitor import LOCAL_FILESYSTEMS
    mount=linux_mount_kind(path,lines)
    if not mount:return False
    root,kind=mount
    return (kind in LOCAL_FILESYSTEMS-{'fuseblk'}
            or (kind=='overlay' and root==Path('/'))
            or (kind=='tmpfs' and root in (Path('/tmp'),Path('/var/tmp'))))

def _validate_local_image(path:str):
    p=Path(path)
    if not p.is_absolute():raise ValueError('Executable path not absolute')
    if os.name=='nt':
        import ctypes
        # Never inspect network/UNC/device/remote paths, even from OS metadata.
        if not re.fullmatch(r'[A-Za-z]:\\',p.anchor) or ctypes.windll.kernel32.GetDriveTypeW(p.anchor)!=3:
            raise ValueError('Only local fixed Windows volumes are supported')
        # An alternative data stream is not the ordinary executable file.
        if ':' in str(p)[2:]:raise ValueError('Alternate data stream refused')
    else:
        if '..' in p.parts or p.parts[1:2] in [('proc',),('sys',),('dev',)]:raise ValueError('Special filesystem path refused')
        with open('/proc/self/mountinfo',encoding='utf-8',errors='surrogateescape') as f:
            data=f.read(4*1024*1024+1)
        if len(data)>4*1024*1024 or not linux_local_image(p,data.splitlines()):raise ValueError('Non-local or unrecognized mounted filesystem refused')
    return p

def inspect_image(selected:Process,engine:core.Engine,cancel:threading.Event,*,reader=read_process,
                  intel_lookup=intel.snapshot,local_match=intel.matches,max_bytes:int|None=None,read_seconds:float|None=None):
    """Hash exactly one selected executable with identity, size and race checks.

    File signatures are independent engine results. Local reported hashes and
    user reviews never authorize quarantine, and no running process is moved.
    """
    if max_bytes is None:max_bytes=MAX_EXECUTABLE
    if read_seconds is None:read_seconds=READ_SECONDS
    if not 1<=max_bytes<=MAX_EXECUTABLE or not 0<read_seconds<=READ_SECONDS:raise ValueError('Invalid executable inspection budget')
    if not selected.key or not selected.image:return Assessment('Unavailable',evidence=('Missing process start identity or executable path.',))
    try:
        p=_validate_local_image(selected.image)
        if not same_image(selected,reader(selected.pid)):raise ValueError('Process or executable changed before checking')
        if getattr(p.lstat(),'st_file_attributes',0)&(0x1000|0x40000|0x400000):raise ValueError('Offline/cloud placeholder excluded')
        with core.regular_open(p)[0] as f:
            start=os.fstat(f.fileno())
            if not stat.S_ISREG(start.st_mode) or start.st_size>max_bytes:
                raise ValueError('Executable exceeds inspection byte limit or is not an ordinary file')
            if selected.image_identity is not None and (start.st_dev,start.st_ino)!=selected.image_identity:
                raise ValueError('Named image does not match Linux process executable identity')
            h=hashlib.sha256();sample=bytearray();total=0;end=time.monotonic()+read_seconds
            # Read at most the initial size plus one byte; reject growth instead
            # of following an indefinitely written file.
            while True:
                core.check_cancel(cancel)
                if time.monotonic()>=end:raise ValueError('Executable hash time limit exceeded')
                b=f.read(min(core.BLOCK,start.st_size-total+1))
                if not b:break
                total+=len(b)
                if total>start.st_size:raise ValueError('Executable grew during hashing')
                h.update(b)
                if len(sample)<core.SAMPLE:sample.extend(b[:core.SAMPLE-len(sample)])
            token=core.identity(start)
            if total!=start.st_size or core.identity(os.fstat(f.fileno()))!=token or core.identity(p.lstat())!=token:
                raise ValueError('Executable file changed during hashing')
            digest=h.hexdigest()
            _,ev=core.classify_sample(bytes(sample),p,start.st_mode,False)
            static_review=any(not x.startswith('Advisory: ') for x in ev)
            # Signature engine reads the same verified file handle only, never
            # runs the executable. Built-in EICAR fixture is not malicious.
            f.seek(0)
            result=engine.scan(f,cancel,total)
            if core.identity(os.fstat(f.fileno()))!=token or core.identity(p.lstat())!=token or not same_image(selected,reader(selected.pid)):
                raise ValueError('Process or executable changed before checking finished')
        if result.detail:ev.append(result.detail)
        matches=[];reviewed_review=False;reputation_error=False
        try:
            with intel_lookup() as db:
                matches=local_match(db,digest)
                # Same local DB snapshot as the downloaded hash indicators.
                # User-reported and imported claims remain evidence only.
                try:
                    from . import reviewed_intel
                    for message,requires_review in reviewed_intel.advisories(db,digest):
                        ev.append(message)
                        if "review data is unavailable or invalid" in message:reputation_error=True
                        elif requires_review:reviewed_review=True
                except ImportError:pass
        except Exception as e:
            # sqlite corruption/lock failures must not be represented as no match.
            reputation_error=True
            ev.append('Local reputation store unavailable: '+type(e).__name__)
        for source,label,updated,provenance in matches:
            ev.append(f'Reported SHA-256 match: {source} | {label} | Updated {updated[:10]} | {provenance} (review only)')
        if digest==core.EICAR_SHA or 'eicar' in result.label.lower():status='Harmless test signature'
        elif result.status=='detected':status='Engine detection (file only)'
        elif matches:status='Reported hash match (review)'
        elif reviewed_review:status='User-reported hash (review)'
        elif result.status=='review' or static_review:status='Review / contextual evidence'
        elif result.status=='no_match' and not reputation_error:status='No engine match (not proof of safety)'
        else:status='Unknown / limited'
        return Assessment(status,digest,total,tuple(ev),engine.name,result.label,token)
    except core.Cancelled:raise
    except (OSError,ValueError,subprocess.SubprocessError) as e:return Assessment('Unavailable',evidence=(core.safe_display(str(e))[:220],))
