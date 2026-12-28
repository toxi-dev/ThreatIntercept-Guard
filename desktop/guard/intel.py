"""Local indicator store. Untrusted feed matches are review-only, never quarantine authority."""
from __future__ import annotations
import contextlib, datetime, hashlib, io, json, os, re, sqlite3, urllib.request, urllib.parse
from pathlib import Path
from . import core
MAX_BYTES=24*1024*1024
MAX_ROWS=300_000
MAX_SOURCES=12
MAX_TOTAL=500_000
HASH=re.compile(r"[0-9a-fA-F]{64}\Z")
BAZAAR_URL="https://mb-api.abuse.ch/api/v1/"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("Unexpected feed redirect refused")

def clean(value,limit):
    if not isinstance(value,str):raise ValueError("Invalid source/label")
    value=value.strip()
    if not value or len(value)>limit or any(not c.isprintable() for c in value):raise ValueError("Invalid source/label")
    return value

def parse_hashes(data):
    """Strict UTF-8 SHA256 lists with optional tab-separated human label; no executable content."""
    if len(data)>MAX_BYTES:raise ValueError("Hash feed exceeds 24 MiB")
    items={}
    for number,line in enumerate(data.decode("utf-8-sig",errors="strict").splitlines(),1):
        if not line.strip() or line.lstrip().startswith("#"):continue
        digest,sep,label=line.strip().partition("\t")
        if not HASH.fullmatch(digest):raise ValueError(f"Invalid SHA-256 on line {number}; expected one hash per line")
        items[digest.lower()]=clean(label,120) if sep else "Reported malicious file hash"
        if len(items)>MAX_ROWS:raise ValueError("Too many unique indicators in feed")
    if not items:raise ValueError("No valid SHA-256 indicators")
    return items

def read_local(path):
    f,st=core.regular_open(Path(path))
    with f:
        if st.st_size>MAX_BYTES:raise ValueError("Hash feed exceeds 24 MiB")
        data=f.read(MAX_BYTES+1)
        if len(data)!=st.st_size or core.identity(os.fstat(f.fileno()))!=core.identity(st):raise ValueError("Feed changed during reading")
    return data

def db_path():return core.STATE/"intelligence.sqlite3"

def check_db(p):
    if p.exists() or p.is_symlink():
        st=p.lstat()
        if core.reparse(st) or not __import__('stat').S_ISREG(st.st_mode):raise ValueError("Unsafe indicator database path")
        if os.name!='nt' and (st.st_uid!=os.geteuid() or st.st_mode&0o077):raise ValueError("Indicator database must be private")

def connect(write=False):
    p=db_path();check_db(p)
    if not write and not p.exists():return None
    if write:
        core.ensure_private_dir(core.STATE)
        if not p.exists():
            try:fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
            except FileExistsError:pass
        check_db(p)
    conn=sqlite3.connect(p if write else p.absolute().as_uri()+'?mode=ro',uri=not write,timeout=5)
    conn.execute('PRAGMA trusted_schema=OFF')
    if write:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, provenance TEXT NOT NULL, updated TEXT NOT NULL, source_sha256 TEXT NOT NULL)')
        conn.execute('CREATE TABLE IF NOT EXISTS hashes (digest TEXT NOT NULL, source TEXT NOT NULL REFERENCES sources(name) ON DELETE CASCADE, label TEXT NOT NULL, PRIMARY KEY(digest,source))')
    else:conn.execute('PRAGMA query_only=ON')
    return conn

def replace_source(name,provenance,data,items=None):
    name=clean(name,72);provenance=clean(provenance,240)
    if len(data)>MAX_BYTES:raise ValueError("Hash feed too large")
    items=parse_hashes(data) if items is None else items
    if not isinstance(items,dict) or not 1<=len(items)<=MAX_ROWS:raise ValueError("Invalid indicator set")
    for digest,label in items.items():
        if not HASH.fullmatch(digest) or digest!=digest.lower():raise ValueError("Invalid hash")
        clean(label,120)
    with contextlib.closing(connect(True)) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            n=db.execute('SELECT count(*) FROM sources WHERE name!=?',(name,)).fetchone()[0]
            total=db.execute('SELECT count(*) FROM hashes WHERE source!=?',(name,)).fetchone()[0]
            if n>=MAX_SOURCES or total+len(items)>MAX_TOTAL:raise ValueError("Local indicator capacity exceeded")
            db.execute('DELETE FROM sources WHERE name=?',(name,))
            db.execute('INSERT INTO sources VALUES (?,?,?,?)',(name,provenance,core.now(),hashlib.sha256(data).hexdigest()))
            db.executemany('INSERT INTO hashes VALUES (?,?,?)',((d,name,l) for d,l in items.items()))
    return len(items)

def import_file(path,name):
    data=read_local(path)
    return replace_source(name,'User-imported local hash list (not independently authenticated)',data)

def sources():
    db=connect()
    if db is None:return []
    with contextlib.closing(db):
        return [{'name':n,'provenance':p,'updated':t,'source_sha256':h,'count':c} for n,p,t,h,c in db.execute('SELECT s.name,s.provenance,s.updated,s.source_sha256,count(h.digest) FROM sources s LEFT JOIN hashes h ON s.name=h.source GROUP BY s.name ORDER BY s.name')]

def remove_source(name):
    if not db_path().exists():return False
    with contextlib.closing(connect(True)) as db,db:
        return bool(db.execute('DELETE FROM sources WHERE name=?',(name,)).rowcount)

@contextlib.contextmanager
def snapshot():
    db=connect()
    try:
        if db:db.execute('BEGIN') # keep one version of feed for the scan
        yield db
    finally:
        if db:db.close()

def matches(db,digest):
    if db is None:return []
    return db.execute('SELECT s.name,h.label,s.updated,s.provenance FROM hashes h JOIN sources s ON h.source=s.name WHERE h.digest=? ORDER BY s.name',(digest,)).fetchall()

def revision(db):
    """A scan/monitor snapshot revision includes reviewed claims, even without feeds."""
    if db is None:return ()
    from . import reviewed_intel
    return tuple(db.execute("SELECT name,source_sha256 FROM sources ORDER BY name")) + (
        ("reviewed_intelligence_generation", reviewed_intel.generation(db)),)

def parse_bazaar(data):
    if len(data)>MAX_BYTES:raise ValueError("Feed response too large")
    obj=json.loads(data)
    if not isinstance(obj,dict) or obj.get('query_status')!='ok' or not isinstance(obj.get('data'),list):raise ValueError('MalwareBazaar returned no usable metadata')
    if len(obj['data'])>200:raise ValueError('Unexpected feed size')
    items={}
    for row in obj['data']:
        if not isinstance(row,dict):raise ValueError('Invalid metadata row')
        digest=row.get('sha256_hash','')
        if not isinstance(digest,str) or not HASH.fullmatch(digest):raise ValueError('Invalid feed hash')
        label=row.get('signature') or 'MalwareBazaar-reported hash'
        try:label=clean(label,120)
        except ValueError:label='MalwareBazaar-reported hash'
        items[digest.lower()]=label
    if not items:raise ValueError('No new metadata indicators; previous feed retained')
    return items

def update_bazaar(api_key,cancel):
    """Only fixed metadata query; no on-device hashes or files leave this device. Key is not stored."""
    if not isinstance(api_key,str) or not 10<=len(api_key)<=256 or any(not c.isascii() or not c.isprintable() or c.isspace() for c in api_key):raise ValueError('Enter your abuse.ch Auth-Key')
    body=urllib.parse.urlencode({'query':'get_recent','selector':'100'}).encode('ascii')
    req=urllib.request.Request(BAZAAR_URL,data=body,headers={'Auth-Key':api_key,'User-Agent':'ThreatIntercept-Guard/0.3','Accept':'application/json'},method='POST')
    opener=urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(req,timeout=20) as res:
            buf=bytearray()
            while True:
                core.check_cancel(cancel); chunk=res.read(64*1024)
                if not chunk:break
                buf.extend(chunk)
                if len(buf)>MAX_BYTES:raise ValueError('Feed response too large')
    except (OSError,ValueError) as e:raise ValueError('MalwareBazaar metadata request failed; check your key and network') from None
    data=bytes(buf);items=parse_bazaar(data)
    core.check_cancel(cancel)
    count=replace_source('MalwareBazaar recent 100','Official abuse.ch API metadata, HTTPS; community classification, not quarantine authority',data,items)
    return f'{count} recent public SHA-256 indicators imported. None of your device files or hashes were sent.'

def inspect_digest(value):
    """Explain exact local indicator matches; no connection, file read or trust change."""
    value=value.strip().lower() if isinstance(value,str) else ""
    if not HASH.fullmatch(value):raise ValueError("Enter exactly 64 hexadecimal SHA-256 characters.")
    if value==core.EICAR_SHA:return "Harmless antivirus test\nEICAR is deliberately non-malicious. No remediation is appropriate."
    from . import reviewed_intel
    with snapshot() as db:
        rows=[] if db is None else db.execute(
            "SELECT s.name,h.label,s.updated,s.provenance,s.source_sha256 FROM hashes h JOIN sources s ON h.source=s.name WHERE h.digest=? ORDER BY s.name",(value,)).fetchall()
        own=reviewed_intel._get(db,"reviewed_local","sha256",value)
        claims=0 if not reviewed_intel._table_present(db,"reviewed_imports") else db.execute(
            "SELECT count(*) FROM reviewed_imports WHERE sha256=? AND verdict='malicious'",(value,)).fetchone()[0]
        out=[f"{len(rows)} matching local source{'s' if len(rows)!=1 else ''} · {claims} imported malicious claim{'s' if claims!=1 else ''}"]
        if own:out.append("Your review: "+own["verdict"].replace("_"," ")+" ("+own["reviewed_at"]+") · advisory only")
        for name,label,updated,provenance,digest in rows:
            out.extend((f"\n{name} — {label}",f"Imported {updated} · {provenance}",f"Source snapshot SHA-256: {digest}"))
        out.append("\nMatches are evidence for review, not confirmed engine detections. No match does not establish safety. This lookup does not search ClamAV signatures or send your hash anywhere.")
        return "\n".join(out)
