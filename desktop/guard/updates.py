"""Signed publisher release-check, verified download and consented Windows installer handoff."""
from __future__ import annotations
import base64, datetime, hashlib, hmac, json, os, platform, re, stat, tempfile, urllib.parse, urllib.request
from pathlib import Path
from . import core, release_config, __version__
MAX_MANIFEST=128*1024
MAX_ARTIFACT=512*1024*1024
SHA256_DER=bytes.fromhex('3031300d060960864801650304020105000420')
VERSION=re.compile(r'(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\Z')
FILENAME=re.compile(r'ThreatIntercept-Guard-[A-Za-z0-9._-]{1,120}\.(zip|tar\.gz|exe|apk)\Z')

def version(v):
    if not isinstance(v,str) or not VERSION.fullmatch(v):raise ValueError('Invalid version')
    return tuple(map(int,v.split('.')))

def verify_rsa(payload,signature,n,e=65537):
    if not isinstance(n,int) or n.bit_length()<3072 or n.bit_length()>4096 or n%2==0 or e!=65537:return False
    width=(n.bit_length()+7)//8
    if len(signature)!=width:return False
    s=int.from_bytes(signature,'big')
    if s>=n:return False
    digest=SHA256_DER+hashlib.sha256(payload).digest()
    expected=b'\0\1'+b'\xff'*(width-len(digest)-3)+b'\0'+digest
    return hmac.compare_digest(pow(s,e,n).to_bytes(width,'big'),expected)

def no_duplicate_pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError('Duplicate manifest key')
        out[key]=value
    return out

def validate_url(url,hosts):
    if not isinstance(url,str) or len(url)>2500:raise ValueError('Invalid release URL')
    p=urllib.parse.urlsplit(url)
    if p.scheme!='https' or p.hostname not in hosts or p.username or p.password or p.port not in (None,443) or p.fragment:raise ValueError('Release URL not an allowed HTTPS origin')
    return url

class CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self,hosts):self.hosts=hosts
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        validate_url(newurl,self.hosts)
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def open_https(url,hosts):
    validate_url(url,hosts)
    return urllib.request.build_opener(CheckedRedirect(hosts)).open(urllib.request.Request(url,headers={'User-Agent':'ThreatIntercept-Guard/0.3','Accept-Encoding':'identity'}),timeout=30)

def release_asset(url,hosts):
    validate_url(url,hosts)
    if not url.startswith(release_config.PUBLISHER_RELEASE_ROOT):raise ValueError('Asset is outside the pinned Guard repository')
    tail=url[len(release_config.PUBLISHER_RELEASE_ROOT):]
    parts=tail.split('/')
    if len(parts)!=2 or not re.fullmatch(r'[A-Za-z0-9._-]{1,80}',parts[0]):raise ValueError('Invalid release tag')
    name=urllib.parse.unquote(parts[1],errors='strict')
    if not FILENAME.fullmatch(name) or '?' in url or '#' in url:raise ValueError('Invalid artifact filename')
    return name

def decode_envelope(raw,n,e,hosts,current=__version__,current_code=release_config.VERSION_CODE,expected_platform=None):
    if len(raw)>MAX_MANIFEST:raise ValueError('Release manifest too large')
    outer=json.loads(raw,object_pairs_hook=no_duplicate_pairs)
    if not isinstance(outer,dict) or set(outer)!={'payload_b64','signature_b64'}:raise ValueError('Invalid release envelope')
    try:payload=base64.b64decode(outer['payload_b64'],validate=True);sig=base64.b64decode(outer['signature_b64'],validate=True)
    except Exception:raise ValueError('Invalid signature encoding') from None
    if not verify_rsa(payload,sig,n,e):raise ValueError('Release signature is invalid')
    obj=json.loads(payload,object_pairs_hook=no_duplicate_pairs)
    if not isinstance(obj,dict) or set(obj)!={'schema','product','platform','version','version_code','asset_url','sha256','size'} or type(obj['schema']) is not int or obj['schema']!=1 or obj['product']!='ThreatIntercept Guard':raise ValueError('Invalid release schema')
    if obj['platform'] not in ('windows-x64','linux-x64') or (expected_platform is not None and obj['platform']!=expected_platform):raise ValueError('Release platform mismatch')
    v=version(obj['version']);cur=version(current);code=obj['version_code']
    if type(code) is not int or not 1<=code<=2147483647:raise ValueError('Invalid release version code')
    if v<cur or code<current_code or ((v==cur)!=(code==current_code)):raise ValueError('Release rollback/version mismatch refused')
    name=release_asset(obj['asset_url'],hosts)
    if obj['version'] not in name:raise ValueError('Asset filename/version mismatch')
    if obj['platform']=='windows-x64' and ('Windows' not in name or not name.endswith(('.zip','.exe'))):raise ValueError('Asset platform mismatch')
    if obj['platform']=='linux-x64' and ('Linux' not in name or not name.endswith('.tar.gz')):raise ValueError('Asset platform mismatch')
    if type(obj['size']) is not int or not 1<=obj['size']<=MAX_ARTIFACT:raise ValueError('Invalid artifact size')
    if not isinstance(obj['sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',obj['sha256']):raise ValueError('Invalid artifact digest')
    return {'version':obj['version'],'version_code':code,'platform':obj['platform'],'available':v>cur,'artifact':{'name':name,'url':obj['asset_url'],'sha256':obj['sha256'],'size':obj['size']}}

def configured():return bool(release_config.MANIFEST_BASE and release_config.PUBLIC_N)
def platform_key():
    x64=platform.machine().lower() in ('x86_64','amd64')
    return 'windows-x64' if os.name=='nt' and x64 else 'linux-x64' if platform.system()=='Linux' and x64 else None

def check(cancel):
    if not configured():raise ValueError('Publisher has not configured a signed release channel. No update connection was attempted.')
    key=platform_key()
    if key is None:raise ValueError('No published update channel for this platform; use the portable source release.')
    core.check_cancel(cancel)
    try:
        with open_https(release_config.MANIFEST_BASE+key+'-v1.json',release_config.ALLOWED_HOSTS) as r:raw=r.read(MAX_MANIFEST+1)
    except OSError as e:raise ValueError('Official signed update channel is unavailable. No update downloaded.') from None
    core.check_cancel(cancel)
    return decode_envelope(raw,int(release_config.PUBLIC_N,16),release_config.PUBLIC_E,release_config.ALLOWED_HOSTS,expected_platform=key)

def validated_download_dir(artifact,directory,hosts):
    name=artifact['name'];size=artifact['size'];digest=artifact['sha256']
    if release_asset(artifact['url'],hosts)!=name:raise ValueError('Asset filename mismatch')
    if not FILENAME.fullmatch(name) or not 1<=size<=MAX_ARTIFACT or not re.fullmatch(r'[0-9a-f]{64}',digest):raise ValueError('Invalid artifact')
    dest=core.abs_path(directory)
    if not dest.is_dir() or any(core.reparse(p.lstat()) for p in (dest,*dest.parents)):raise ValueError('Choose an ordinary local folder')
    if os.name=='nt' and str(dest).startswith('\\\\'):raise ValueError('Network paths are not supported')
    if os.name!='nt':
        st=dest.stat()
        if st.st_uid!=os.geteuid() or st.st_mode&0o022:raise ValueError('Select a folder owned by you and not writable by other users')
    return dest

def verified_download(artifact,directory,cancel,hosts,progress=lambda a,b:None,opener=open_https):
    """Accept only an artifact from a verified manifest, verify before atomic publish; never open/execute."""
    dest=validated_download_dir(artifact,directory,hosts)
    name=artifact['name'];size=artifact['size'];digest=artifact['sha256']
    target=dest/name
    if target.exists() or target.is_symlink():raise FileExistsError('An update file already exists; choose another folder')
    fd,tmp=tempfile.mkstemp(prefix='.guard-update-',suffix='.part',dir=dest);tmpp=Path(tmp)
    try:
        total=0;h=hashlib.sha256()
        with os.fdopen(fd,'wb') as f,opener(artifact['url'],hosts) as res:
            while True:
                core.check_cancel(cancel);b=res.read(1024*1024)
                if not b:break
                total+=len(b)
                if total>size:raise ValueError('Downloaded file exceeds signed size')
                f.write(b);h.update(b);progress(total,size)
            f.flush();os.fsync(f.fileno())
        if total!=size or not hmac.compare_digest(h.hexdigest(),digest):raise ValueError('Downloaded file does not match signed size or hash')
        core.check_cancel(cancel)
        disk_hash,verified=core.hash_file(tmpp)
        if disk_hash!=digest or verified.st_size!=size or verified.st_nlink!=1:raise ValueError('Downloaded file changed before publishing')
        with core.pin_parents(target,True) as pinned:
            prior=os.stat(tmpp.name,dir_fd=pinned,follow_symlinks=False) if pinned is not None else tmpp.lstat()
            if core.identity(prior)!=core.identity(verified):raise ValueError('Download changed at the pinned location')
            if pinned is not None:os.link(tmpp.name,target.name,src_dir_fd=pinned,dst_dir_fd=pinned,follow_symlinks=False)
            else:os.link(tmpp,target)
        final_hash,final_st=core.hash_file(target)
        if final_hash!=digest or (final_st.st_dev,final_st.st_ino)!=(verified.st_dev,verified.st_ino):
            raise ValueError('Downloaded package changed after save; do not install it')
        return target
    finally:tmpp.unlink(missing_ok=True)


def windows_update_artifact(release):
    """Only a newer exact official Windows Setup EXE may enter the install flow."""
    if platform_key()!="windows-x64" or core.elevated():
        raise ValueError("Install updates in Guard as your normal Windows user (not as administrator).")
    if not isinstance(release,dict) or release.get("platform")!="windows-x64" or release.get("available") is not True:
        raise ValueError("No verified newer Windows release.")
    ver=release.get("version")
    code=release.get("version_code")
    if version(ver)<=version(__version__) or type(code) is not int or code<=release_config.VERSION_CODE:
        raise ValueError("Refusing a same-version or older installer.")
    a=release["artifact"]
    name=f"ThreatIntercept-Guard-{ver}-Windows-x64-Setup.exe"
    if a.get("name")!=name or a.get("url")!=release_config.PUBLISHER_RELEASE_ROOT+f"v{ver}/"+name:
        raise ValueError("This release is not the official Windows installer.")
    if release_asset(a["url"],release_config.ALLOWED_HOSTS)!=name or type(a.get("size")) is not int or not 1<=a["size"]<=MAX_ARTIFACT or not isinstance(a.get("sha256"),str) or not re.fullmatch(r"[a-f0-9]{64}",a["sha256"]):
        raise ValueError("Invalid signed installer metadata.")
    return a

def private_update_dir(p,create=True):
    p=core.abs_path(p)
    for d in (p,*p.parents):
        if d.exists() or d.is_symlink():
            st=d.lstat()
            if core.reparse(st) or not stat.S_ISDIR(st.st_mode):
                raise ValueError("Linked update storage refused.")
    if create:p=core.ensure_private_dir(p)
    elif not p.is_dir():raise ValueError("Update directory does not exist.")
    if os.name=="nt" and not core.windows_owned_by_current_user(p):
        raise PermissionError("Update directory ownership or private-write permissions could not be verified.")
    return p

def reusable_windows_installer(release,storage,cancel):
    """Reuse only an exact newer signed installer in a bounded managed cache."""
    a=windows_update_artifact(release)
    visits=0
    with os.scandir(storage) as entries:
        for entry in entries:
            core.check_cancel(cancel)
            visits+=1
            if visits>128:break
            if not entry.name.startswith("install-") or not entry.is_dir(follow_symlinks=False):continue
            candidate=Path(entry.path)/a["name"]
            try:
                st=candidate.lstat()
                if core.reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_size!=a["size"]:continue
                verified=verified_installer_file(candidate,release)
                core.check_cancel(cancel)
                return verified
            except (OSError,ValueError):
                continue
    return None

def verified_download_or_reuse(artifact,directory,cancel,hosts,progress=lambda a,b:None,opener=open_https):
    """A portable download may be reused, but never overwrite an existing file."""
    target=validated_download_dir(artifact,directory,hosts)/artifact["name"]
    if target.exists() or target.is_symlink():
        core.check_cancel(cancel)
        st=target.lstat()
        if core.reparse(st) or not stat.S_ISREG(st.st_mode) or st.st_size!=artifact["size"]:raise FileExistsError("Existing file does not match the signed release; choose a different folder.")
        digest,st=core.hash_file(target)
        core.check_cancel(cancel)
        if st.st_nlink!=1 or digest!=artifact["sha256"]:raise FileExistsError("Existing file does not match the signed release; choose a different folder.")
        progress(artifact["size"],artifact["size"])
        return target
    return verified_download(artifact,directory,cancel,hosts,progress,opener)

def stage_windows_installer(release,cancel,progress=lambda a,b:None,opener=open_https):
    a=windows_update_artifact(release)
    root=private_update_dir(core.STATE)
    storage=private_update_dir(root/"updates")
    cached=reusable_windows_installer(release,storage,cancel)
    if cached is not None:
        progress(a["size"],a["size"]);return cached
    stage=private_update_dir(Path(tempfile.mkdtemp(prefix="install-",dir=storage)))
    try:
        return verified_download(a,stage,cancel,release_config.ALLOWED_HOSTS,progress,opener)
    except BaseException:
        # Only the unique private staging directory created by this call, never old versions.
        try:stage.rmdir()
        except OSError:pass
        raise

def verified_installer_file(path,release):
    a=windows_update_artifact(release)
    p=core.abs_path(path);root=core.abs_path(core.STATE/"updates")
    if p.parent.parent!=root or not p.parent.name.startswith("install-") or p.name!=a["name"]:
        raise ValueError("Installer is not in Guard's managed staging location.")
    for d in (root.parent,root,p.parent):private_update_dir(d,create=False)
    if any(core.reparse(d.lstat()) for d in (p,*p.parents)):
        raise ValueError("Linked installer refused.")
    if not core.windows_owned_by_current_user(p):raise PermissionError("Installer ownership or write ACL could not be verified.")
    digest,s=core.hash_file(p)
    if s.st_nlink!=1 or s.st_size!=a["size"] or not hmac.compare_digest(digest,a["sha256"]):
        raise ValueError("Installer no longer matches the signed release.")
    with core.regular_open(p)[0] as f:
        if f.read(2)!=b"MZ":raise ValueError("Verified download is not a Windows EXE.")
    return p

def launch_windows_installer(path,release):
    """Launch only the freshly reverified staged EXE, after explicit user consent.
    Hold the file against write/delete races through CreateProcess; no shell or
    auto-elevation. The installer performs the user-approved update and restarts.
    """
    import ctypes, subprocess
    from ctypes import wintypes
    if os.name!="nt":raise ValueError("Windows installer handoff is Windows-only.")
    p=core.abs_path(path)
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    create=k.CreateFileW
    create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    create.restype=wintypes.HANDLE
    close=k.CloseHandle
    close.argtypes=[wintypes.HANDLE];close.restype=wintypes.BOOL
    with core.pin_parents(p,True):
        h=create(str(p),0x80000000,1,None,3,0x00200000,None)
        if h in (None,ctypes.c_void_p(-1).value):raise OSError("Cannot pin staged installer; try the download again.")
        try:
            p=verified_installer_file(p,release)
            return subprocess.Popen([str(p),"/SILENT","/NORESTART","/SP-","/GUARDUPDATE=1"],
                                    cwd=str(p.parent),shell=False,close_fds=True)
        finally:close(h)
