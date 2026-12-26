"""Artifact-only Windows desktop qualification. Run from desktop/ on hosted Windows runner."""
from __future__ import annotations
import hashlib, importlib.metadata, json, os, pathlib, queue, shutil, signal, sqlite3, ssl, struct, subprocess, sys, tempfile, threading, time, tkinter, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
PACK=ROOT/'packaging/windows'
EXPECTED_RELEASE='0.3.10'
EXPECTED_SOURCE_ZIP_SHA='4cdc88ebff6d4d2d246f62e88b0113eabc9da53a2d9038b8cb9ed4bf92343de0'
NOTICE_SHA='d13b28e4133266ee0409dc12652b9f3e949591a24c1267d563b6297cabf72a2f'
PYI='6.22.3'
EXACT_NAMES=('LibTomMath-LICENSE.txt','OpenSSL-3.5.9-LICENSE.txt','PyInstaller-COPYING.txt','Python-3.14.10-LICENSE.txt','SQLite-public-domain-notice.txt','Tcl-Tk-license.terms','zlib-1.3.2-LICENSE.txt')

def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def run(args,timeout=120,**kw):return subprocess.run([str(x) for x in args],cwd=ROOT,check=True,timeout=timeout,**kw)
def verify_source():
    manifest=json.loads((ROOT/'BUILD-MANIFEST.json').read_text(encoding='utf-8'))
    if manifest['version']!=EXPECTED_RELEASE or manifest['version_code']!=13:raise RuntimeError('Unexpected source version')
    for name,digest in manifest['source_sha256'].items():
        f=(ROOT/name).resolve()
        if not f.is_relative_to(ROOT) or sha(f)!=digest:raise RuntimeError('Source file digest mismatch: '+name)
    return manifest

def qualify_source():
    if os.name!='nt' or struct.calcsize('P')!=8 or tuple(sys.version_info[:3])!=(3,14,10):raise RuntimeError('Expected Windows x64 Python 3.14.10 only')
    if importlib.metadata.version('pyinstaller')!=PYI:raise RuntimeError('Unexpected PyInstaller version')
    if not ssl.OPENSSL_VERSION.startswith('OpenSSL 3.5.9') or sqlite3.sqlite_version!='3.50.4' or tkinter.Tcl().eval('info patchlevel')!='9.0.4':raise RuntimeError('Runtime versions differ from preserved notice set; inspect before packaging')
    openssl=shutil.which('openssl')
    if not openssl:
        p=pathlib.Path(os.environ.get('ProgramFiles',r'C:\Program Files'))/'Git/usr/bin/openssl.exe'
        if p.is_file():os.environ['PATH']=str(p.parent)+os.pathsep+os.environ.get('PATH','');openssl=str(p)
    if not openssl:raise RuntimeError('OpenSSL missing; RSA qualification must not be skipped')
    os.environ['PYTHONDONTWRITEBYTECODE']='1'
    # Existing suite uses only generated harmless fixtures. Abort on any actual failure.
    run([sys.executable,'-m','unittest','discover','-s','tests','-v'])
    run([sys.executable,'-u','tests/ui_smoke.py'],timeout=720)
    run([sys.executable,'-u','tests/reviewed_ui_smoke.py'],timeout=180)
    run([sys.executable,'-u','tests/posture_ui_smoke.py'],timeout=180)
    subprocess.run([sys.executable,'tests/qualify_official_engine.py'],cwd=ROOT,check=True,timeout=600)
    # Explicit native Windows ACL behavior must pass, not skip.
    from importlib.util import spec_from_file_location,module_from_spec
    sys.path.insert(0,str(ROOT))
    spec=spec_from_file_location('guard_native_acl_qa',PACK/'qualify_acl.py');mod=module_from_spec(spec);spec.loader.exec_module(mod);mod.main()

def build(work):
    os.environ['PYINSTALLER_CONFIG_DIR']=str(work/'cache')
    common=[sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onedir','--noupx','--distpath',work/'dist','--workpath',work/'work','--specpath',work/'spec']
    run(common+['--windowed','--name','ThreatInterceptGuard','--icon',ROOT/'guard/assets/guard.ico','--version-file',ROOT/'version-info.txt','--add-data',str(ROOT/'guard/assets')+':guard/assets',ROOT/'Guard.pyw'],timeout=240)
    run(common+['--console','--name','ThreatInterceptGuardCLI','--add-data',str(ROOT/'guard/assets')+':guard/assets',ROOT/'GuardCLI.py'],timeout=240)
    return work/'dist/ThreatInterceptGuard',work/'dist/ThreatInterceptGuardCLI'

def qualify_frozen(gui,cli,work):
    g=gui/'ThreatInterceptGuard.exe';c=cli/'ThreatInterceptGuardCLI.exe';report=work/'hidden-gui-test.txt'
    startup=subprocess.STARTUPINFO();startup.dwFlags|=subprocess.STARTF_USESHOWWINDOW;startup.wShowWindow=subprocess.SW_HIDE
    run([g,'--self-test',report],startupinfo=startup,creationflags=subprocess.CREATE_NO_WINDOW)
    if not report.read_text(encoding='utf-8').startswith('PASS:'):raise RuntimeError('Hidden frozen GUI qualification did not pass')
    output=run([c,'--version'],capture_output=True,text=True).stdout.strip()
    if output!=EXPECTED_RELEASE:raise RuntimeError('Frozen CLI version mismatch')
    home=work/'qa-home';folder=home/'Downloads';folder.mkdir(parents=True);feed=work/'qa-intel.txt';fixture=b'Harmless frozen monitor QA file, not executable';feed.write_text(hashlib.sha256(fixture).hexdigest()+'\n',encoding='ascii')
    from guard import background
    background._windows_create_private(home/'.threatintercept-guard')
    env={**os.environ,'USERPROFILE':str(home),'HOME':str(home)}
    run([c,'intel-import',feed,'--name','QA review fixture','--confirm'],env=env)
    # Query Defender read-only from the exact frozen CLI before monitoring.
    # Native Windows runner policy varies; never enable/disable Defender for QA.
    defender_before=json.loads(run([c,'defender-status'],env=env,capture_output=True,text=True).stdout)
    p=subprocess.Popen([str(c),'monitor',str(folder),'--no-native-notifications','--confirm'],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    q=queue.Queue();threading.Thread(target=lambda:[q.put(line) for line in p.stdout],daemon=True).start();found=False
    try:
        deadline=time.monotonic()+25;created=False
        while time.monotonic()<deadline:
            try:line=q.get(timeout=.5)
            except queue.Empty:continue
            event=json.loads(line)
            if event.get('event')=='running' and not created:(folder/'qa-new-file.txt').write_bytes(fixture);created=True
            if event.get('event')=='alert':
                if event.get('status')!='review' or 'Notification only' not in event.get('action',''):raise RuntimeError('Unexpected monitor alert classification')
                found=True;break
        if not found or (folder/'qa-new-file.txt').read_bytes()!=fixture:raise RuntimeError('Frozen monitor did not detect the new harmless file or changed it')
        if p.poll() is not None:raise RuntimeError('Frozen monitor unexpectedly exited')
        defender_during=json.loads(run([c,'defender-status'],env=env,capture_output=True,text=True).stdout)
        if p.poll() is not None:raise RuntimeError('Frozen monitor exited during Defender status query')
        if defender_before.get('available') and defender_during.get('available'):
            observed=[]
            for field in ('enabled','realtime','service','mode','tamper_protected'):
                a,b=defender_before.get(field),defender_during.get(field)
                if a is not None and b is not None:
                    if a!=b:raise RuntimeError('Defender reported changed protection state during harmless Guard monitoring: '+field)
                    observed.append(field)
            active=(defender_before.get('mode')=='Normal (active)' and
                    all(defender_before.get(x) is True and defender_during.get(x) is True for x in ('enabled','realtime','service')) and
                    defender_during.get('mode')=='Normal (active)')
            print('Defender read-only coexistence observation: '+('active real-time protection remained on' if active else 'active mode not confirmed')+'; unchanged known fields: '+(', '.join(observed) or 'none'))
        else:
            print('Defender read-only coexistence observation: status unavailable on runner; active protection not verified')
    finally:
        if p.poll() is None:
            try:p.send_signal(signal.CTRL_BREAK_EVENT);p.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):p.terminate();p.wait(timeout=5)
    records=json.loads((home/'.threatintercept-guard/monitor-alerts.json').read_text(encoding='utf-8'))
    if records[-1]['status']!='review':raise RuntimeError('Monitor alert not persisted')
    print('PASS: actual frozen GUI (hidden), CLI version, new harmless monitored-file REVIEW, alert recorded, original unchanged. No OS toast or user data tested.')

def package(gui,cli,manifest):
    output=ROOT/'release-output';output.mkdir(exist_ok=True)
    archive=output/'ThreatIntercept-Guard-0.3.10-Windows-x64-standalone.zip';folder='ThreatIntercept-Guard-0.3.10-Windows-x64';notices=PACK/'runtime-licenses.zip'
    if sha(notices)!=NOTICE_SHA:raise RuntimeError('Runtime notice archive digest mismatch')
    entries={}
    for base,prefix in ((gui,''),(cli,'CLI/')):
        for p in base.rglob('*'):
            if p.is_file():entries[prefix+p.relative_to(base).as_posix()]=p
    for n,a in [('README.md','User-guide.md'),('LICENSE','LICENSE'),('BUILD-MANIFEST.json','Source-build-manifest.json')]:entries[a]=ROOT/n
    with zipfile.ZipFile(notices) as z:
        expected={'licenses/'+n for n in EXACT_NAMES}
        if set(z.namelist())!=expected:raise RuntimeError('Unexpected license archive contents')
        license_data={n:z.read(n) for n in expected}
    license_actual=pathlib.Path(sys.base_prefix)/'LICENSE.txt'
    if not license_actual.is_file():raise RuntimeError('Actual Python runtime license missing')
    license_data['licenses/Python-3.14.10-LICENSE.txt']=license_actual.read_bytes()
    license_data['licenses/zlib-ng-LICENSE.txt']=(PACK/'zlib-ng-LICENSE.txt').read_bytes()
    readme='''ThreatIntercept Guard 0.3.10 — Windows x64 standalone\n\nExtract everything. Double-click ThreatInterceptGuard.exe; CLI is under CLI/. No Python install required. This is unsigned Windows distribution software; verify the official signed release manifest and checksum; do not disable Defender.\n\nContinuous whole-accessible-device background monitoring is opt-in and continues after the window closes; reopen Guard to stop it. No autostart; custom personal folders are optional. Default notification-only; files outside eligible personal locations are never automatically moved. Confirmed permanent deletion requires explicit typed authorization and verified quarantine first. Review-only findings can be reversibly isolated but are never purged. EICAR test files are excluded from automatic remediation. Read User-guide.md for scope and limitations; native notification delivery depends on OS. Guard is not a kernel-level real-time antivirus.\n\nNative hosted Windows tests qualified this exact artifact; source, hidden GUI, ACL and harmless continuous monitor tests passed. No malware or personal device files were tested; no Defender settings were changed.\n'''
    build_meta={'product':'ThreatIntercept Guard','version':EXPECTED_RELEASE,'version_code':13,'architecture':'x86_64','platform':'GitHub-hosted Windows 2025','python_runtime':sys.version.split()[0],'pyinstaller':PYI,'source_archive_sha256':EXPECTED_SOURCE_ZIP_SHA,'source_manifest_verified':True,'git_revision':os.environ.get('GITHUB_SHA','unknown'),'app_exe_sha256':sha(gui/'ThreatInterceptGuard.exe'),'cli_exe_sha256':sha(cli/'ThreatInterceptGuardCLI.exe'),'tests':'Source suite passed; native owner/DACL positive+negative and safe confirmation/purge/restore tests passed; hidden frozen GUI and actual benign continuous monitor passed. No native OS toast delivery claimed.','authenticode':'Not signed'}
    meta={'README.txt':readme.encode(),'Build-manifest.json':(json.dumps(build_meta,indent=2)+'\n').encode(),**license_data}
    checks=''.join(f'{sha(p)}  {name}\n' for name,p in sorted(entries.items()))+''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n' for name,data in sorted(meta.items()));meta['SHA256SUMS.txt']=checks.encode()
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for name,p in sorted(entries.items()):z.write(p,folder+'/'+name)
        for name,data in sorted(meta.items()):z.writestr(folder+'/'+name,data)
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for line in checks.splitlines():
            digest,name=line.split('  ',1);assert hashlib.sha256(z.read(folder+'/'+name)).hexdigest()==digest,name
    digest=sha(archive);(output/(archive.name+'.sha256')).write_text(digest+'  '+archive.name+'\n',encoding='ascii');print('Qualified artifact:',archive.name,'bytes:',archive.stat().st_size,'SHA256:',digest)

def main():
    if pathlib.Path.cwd().resolve()!=ROOT:raise RuntimeError('Run from desktop source root')
    manifest=verify_source();qualify_source()
    with tempfile.TemporaryDirectory(prefix='guard-windows-ci-') as name:
        work=pathlib.Path(name);gui,cli=build(work);qualify_frozen(gui,cli,work);package(gui,cli,manifest)
if __name__=='__main__':main()
