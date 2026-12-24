"""Signed publisher release-check and verified download, never executes an update."""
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

def verified_download(artifact,directory,cancel,hosts,progress=lambda a,b:None,opener=open_https):
    """Accept only an artifact from a verified manifest, verify before atomic publish; never open/execute."""
    name=artifact['name'];size=artifact['size'];digest=artifact['sha256']
    if release_asset(artifact['url'],hosts)!=name:raise ValueError('Asset filename mismatch')
    if not FILENAME.fullmatch(name) or not 1<=size<=MAX_ARTIFACT or not re.fullmatch(r'[0-9a-f]{64}',digest):raise ValueError('Invalid artifact')
    dest=core.abs_path(directory)
    if not dest.is_dir() or any(core.reparse(p.lstat()) for p in (dest,*dest.parents)):raise ValueError('Choose an ordinary local folder')
    if os.name=='nt' and str(dest).startswith('\\\\'):raise ValueError('Network paths are not supported')
    if os.name!='nt':
        st=dest.stat()
        if st.st_uid!=os.geteuid() or st.st_mode&0o022:raise ValueError('Select a folder owned by you and not writable by other users')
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
