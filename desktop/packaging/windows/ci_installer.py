"""Build and smoke-test the real Windows installer from the qualified portable ZIP."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "packaging/windows"
APP_ID = "{7525B4C0-61DD-4F86-8658-C5D5854E80BA}"
UNINSTALL_KEY = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_ID}_is1"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(args, **kw):
    return subprocess.run([str(x) for x in args], cwd=ROOT, timeout=180, check=True, **kw)


def unpack_qualified_payload(archive, folder, work):
    with zipfile.ZipFile(archive) as source:
        payload = work / folder
        seen = set()
        for item in source.infolist():
            parts = item.filename.split("/")
            if item.is_dir() or len(parts) < 2 or parts[0] != folder or any(
                not p or p in (".", "..") or "\\" in p or ":" in p for p in parts
            ) or item.filename.casefold() in seen:
                raise RuntimeError("Unexpected portable ZIP member")
            seen.add(item.filename.casefold())
            source.extract(item, work)
    checks = {}
    for line in (payload / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        p = payload / name
        if not p.resolve().is_relative_to(payload.resolve()) or sha(p) != digest:
            raise RuntimeError("Portable payload verification failed: " + name)
        checks[name] = digest
    if set(checks) | {"SHA256SUMS.txt"} != {p.relative_to(payload).as_posix() for p in payload.rglob("*") if p.is_file()}:
        raise RuntimeError("Portable payload contains unverified or omitted files")
    return payload, checks


def registry_record():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return {name: winreg.QueryValueEx(key, name)[0]
                for name in ("DisplayName", "DisplayVersion", "InstallLocation", "UninstallString")}


def qualify_running_worker_block(setup,app,uninstall,work,version):
    """Actual installed no-window worker prevents direct setup/uninstall."""
    import sys
    sys.path.insert(0,str(ROOT))
    from guard import background
    home=work/"worker-installer-qa";home.mkdir()
    folder=home/"Downloads";folder.mkdir()
    (folder/"fixture.txt").write_text("Harmless installer blocker fixture",encoding="utf-8")
    background._windows_create_private(home/".threatintercept-guard")
    env={**os.environ,"HOME":str(home),"USERPROFILE":str(home)}
    cli=app/"CLI/ThreatInterceptGuardCLI.exe"
    def status():
        r=subprocess.run([str(cli),"monitor-status"],env=env,capture_output=True,text=True,timeout=10)
        return json.loads(r.stdout)
    run([cli,"monitor-background",folder,"--no-native-notifications","--confirm"],env=env)
    try:
        until=time.monotonic()+35
        last={}
        while time.monotonic()<until:
            last=status()
            if last.get("phase")=="running":break
            time.sleep(.25)
        if last.get("phase")!="running":raise RuntimeError("Installed background worker did not start")
        session=last["session"];digest=sha(app/"ThreatInterceptGuard.exe")
        for candidate,label in ((setup,"blocked-setup"),(uninstall,"blocked-uninstall")):
            result=subprocess.run([str(candidate),"/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART","/SP-","/LOG="+str(work/(label+".log"))],cwd=ROOT,timeout=35,capture_output=True)
            if result.returncode==0:raise RuntimeError("Installer/uninstaller did not block active monitoring")
            current=status()
            if registry_record()["DisplayVersion"]!=version or sha(app/"ThreatInterceptGuard.exe")!=digest or not current["active"] or current["session"]!=session:raise RuntimeError("Blocked install changed active worker or installation")
    finally:
        run([cli,"monitor-stop","--confirm"],env=env,capture_output=True)
        end=time.monotonic()+25
        while status()["active"] and time.monotonic()<end:time.sleep(.25)
        if status()["active"]:raise RuntimeError("Installer QA background worker did not stop safely")
    print("PASS: direct Windows setup and uninstall blocked real installed background worker; stopped explicitly before proceeding.")


def qualify_install(setup, payload, checks, version, work):
    # This runs only on a fresh ephemeral hosted Windows runner; refuse to touch
    # a pre-existing installation. No system data, permissions, or Defender changes.
    app = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "ThreatIntercept Guard"
    shortcut = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/ThreatIntercept Guard/ThreatIntercept Guard.lnk"
    if app.exists() or shortcut.exists():
        raise RuntimeError("Existing Guard installation; refusing destructive qualification")
    try:
        registry_record()
    except FileNotFoundError:
        pass
    else:
        raise RuntimeError("Existing uninstall entry; refusing qualification")

    # A unique harmless sentinel tests retention of settings/quarantine outside
    # the app directory. The ephemeral runner's profile is not the user's device.
    state = Path.home() / ".threatintercept-guard"
    state.mkdir(exist_ok=True)
    retained = state / ("installer-qa-retain-" + uuid.uuid4().hex)
    retained.mkdir()
    marker = retained / "quarantine-retention.txt"
    fixture = b"Harmless installer retention verification.\n"
    marker.write_bytes(fixture)
    try:
        run([setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
             "/LOG=" + str(work / "install.log")])
        record = registry_record()
        if record["DisplayName"] != "ThreatIntercept Guard" or record["DisplayVersion"] != version:
            raise RuntimeError("Wrong per-user installed-app metadata")
        if Path(record["InstallLocation"]).resolve() != app.resolve():
            raise RuntimeError("Installer did not use the expected per-user directory")
        if not shortcut.is_file():
            raise RuntimeError("Start menu shortcut was not created")
        for name, digest in checks.items():
            if sha(app / name) != digest:
                raise RuntimeError("Installed file differs from qualified ZIP: " + name)
        if sha(app / "SHA256SUMS.txt") != sha(payload / "SHA256SUMS.txt"):
            raise RuntimeError("Installed checksum inventory changed")
        if marker.read_bytes() != fixture:
            raise RuntimeError("Install changed user data")

        # Launch the ACTUAL installed GUI and CLI, not a mock or source entry point.
        qa_home = work / "qa-home"
        qa_home.mkdir()
        env = {**os.environ, "HOME": str(qa_home), "USERPROFILE": str(qa_home)}
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        report = work / "installed-gui-test.txt"
        run([app / "ThreatInterceptGuard.exe", "--self-test", report],
            env=env, startupinfo=startup, creationflags=subprocess.CREATE_NO_WINDOW)
        if not report.read_text(encoding="utf-8").startswith("PASS:"):
            raise RuntimeError("Installed GUI qualification failed")
        output = run([app / "CLI/ThreatInterceptGuardCLI.exe", "--version"],
                     env=env, capture_output=True, text=True).stdout.strip()
        if output != version:
            raise RuntimeError("Installed CLI version mismatch")

        uninstall = Path(record["UninstallString"].strip('"'))
        if not uninstall.is_file() or uninstall.parent.resolve() != app.resolve() or not uninstall.name.lower().startswith("unins"):
            raise RuntimeError("Unexpected uninstaller path")
        qualify_running_worker_block(setup,app,uninstall,work,version)
        run([uninstall, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
             "/LOG=" + str(work / "uninstall.log")])
        deadline = time.monotonic() + 15
        while uninstall.exists() and time.monotonic() < deadline:
            time.sleep(.25)
        if (app / "ThreatInterceptGuard.exe").exists() or (app / "CLI/ThreatInterceptGuardCLI.exe").exists() or shortcut.exists():
            raise RuntimeError("Uninstall failed to remove installed application and shortcut")
        try:
            registry_record()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("Uninstall entry still present")
        if marker.read_bytes() != fixture:
            raise RuntimeError("Uninstall changed user data")
    finally:
        if marker.is_file() and marker.read_bytes() == fixture:
            marker.unlink()
            retained.rmdir()
    print("PASS: installer verified complete exact frozen payload, current-user Add/remove Apps registration, Start menu shortcut, actual installed GUI and CLI launch, native uninstall and preserved profile sentinel.")


def qualify_upgrade(setup, version, work):
    """Actual old->new current-user upgrade, including signed staging and relaunch.
    This is an isolated hosted runner, never the owner's Windows machine.
    """
    import base64, csv, io, re, shutil, sys, threading
    from unittest.mock import patch
    sys.path.insert(0,str(ROOT))
    from guard import core, updates, release_config
    old_version="0.3.10"
    old_name=f"ThreatIntercept-Guard-{old_version}-Windows-x64-Setup.exe"
    old={"name":old_name,"url":release_config.PUBLISHER_RELEASE_ROOT+f"v{old_version}/"+old_name,
         "sha256":"2b12088a4aed99f78ccedc143d995446b9c9842d189962d712d19dbf5bdf5eeb","size":25882109}
    app=Path(os.environ["LOCALAPPDATA"])/"Programs"/"ThreatIntercept Guard"
    old_setup=updates.verified_download(old,work,threading.Event(),release_config.ALLOWED_HOSTS)
    run([old_setup,"/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART","/SP-","/LOG="+str(work/"old-install.log")])
    if registry_record()["DisplayVersion"]!=old_version:raise RuntimeError("Prior installed version missing")
    state=Path.home()/".threatintercept-guard";state.mkdir(exist_ok=True)
    retained=state/("update-qa-"+uuid.uuid4().hex);retained.mkdir();marker=retained/"retained.txt"
    marker.write_bytes(b"Harmless upgrade-retention sentinel")
    fixture=marker.read_bytes()
    # Test the exact native ownership check in an isolated staging fixture;
    # some elevated hosted runners default new object ownership to Administrators.
    sysroot=Path(os.environ["SystemRoot"])/"System32"
    sid=list(csv.reader(subprocess.check_output([str(sysroot/"whoami.exe"),"/user","/fo","csv","/nh"],text=True).splitlines()))[0][-1]
    if not re.fullmatch(r"S-1-(?:\d+-)+\d+",sid):raise RuntimeError("Cannot identify fixture user SID")
    def private(path,directory=False):
        rights="(OI)(CI)F" if directory else "F";icacls=str(sysroot/"icacls.exe")
        for args in ([icacls,str(path),"/setowner","*"+sid],
                     [icacls,str(path),"/grant:r","*"+sid+":"+rights,"*S-1-5-18:"+rights,"*S-1-5-32-544:"+rights],
                     [icacls,str(path),"/inheritance:r"]):
            subprocess.run(args,capture_output=True,check=True,timeout=20)
        if not core.windows_owned_by_current_user(path):raise RuntimeError("Fixture ACL refused")
    original_private=updates.private_update_dir
    def fixture_private(path,create=True):
        if create:
            core.ensure_private_dir(path);private(path,True)
        return original_private(path,create)
    # A disposable manifest signer is used solely to exercise the exact decoder
    # with the actual produced installer. No publisher private key goes to CI.
    exe=shutil.which("openssl") or str(Path(os.environ["ProgramFiles"])/"Git/usr/bin/openssl.exe")
    key=work/"upgrade-test-key.pem"
    subprocess.run([exe,"genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",str(key)],check=True,capture_output=True)
    n=int(subprocess.check_output([exe,"rsa","-in",str(key),"-noout","-modulus"],stderr=subprocess.DEVNULL).decode().split("=")[1],16)
    payload=json.dumps({"schema":1,"product":"ThreatIntercept Guard","platform":"windows-x64",
                        "version":version,"version_code":release_config.VERSION_CODE,
                        "asset_url":release_config.PUBLISHER_RELEASE_ROOT+f"v{version}/"+setup.name,
                        "sha256":sha(setup),"size":setup.stat().st_size},separators=(",",":")).encode()
    sig=subprocess.run([exe,"dgst","-sha256","-sign",str(key)],input=payload,capture_output=True,check=True).stdout
    raw=json.dumps({"payload_b64":base64.b64encode(payload).decode(),"signature_b64":base64.b64encode(sig).decode()}).encode()
    release=updates.decode_envelope(raw,n,65537,release_config.ALLOWED_HOSTS,current=old_version,current_code=13,expected_platform="windows-x64")
    try:
        # Simulate the installed old version and normal privilege check *only on the
        # ephemeral elevated test runner*. Real staging ACL checks are not mocked.
        with patch.object(updates,"__version__",old_version),patch.object(release_config,"VERSION_CODE",13),patch.object(core,"STATE",work/"guard-update-fixture"),patch.object(core,"elevated",return_value=False),patch.object(updates,"private_update_dir",side_effect=fixture_private):
            staged=updates.stage_windows_installer(release,threading.Event(),opener=lambda *a:setup.open("rb"))
            private(staged)
            assert sha(staged)==sha(setup)
            proc=updates.launch_windows_installer(staged,release)
            if proc.wait(timeout=180)!=0:raise RuntimeError("In-app installer failed")
        if registry_record()["DisplayVersion"]!=version or marker.read_bytes()!=fixture:
            raise RuntimeError("Update did not upgrade version or preserve profile")
        # Confirm installer restarted the exact installed Guard executable.
        ps=str(sysroot/"WindowsPowerShell/v1.0/powershell.exe")
        query="$p=Get-CimInstance Win32_Process -Filter 'Name=''ThreatInterceptGuard.exe'''; @($p|Select-Object ProcessId,ExecutablePath)|ConvertTo-Json -Compress"
        found=None
        for _ in range(25):
            raw=subprocess.check_output([ps,"-NoProfile","-NonInteractive","-Command",query],text=True).strip()
            rows=json.loads(raw) if raw else []
            if isinstance(rows,dict):rows=[rows]
            found=next((x for x in rows if x.get("ExecutablePath") and Path(x["ExecutablePath"]).resolve()==(app/"ThreatInterceptGuard.exe").resolve()),None)
            if found:break
            time.sleep(.5)
        if not found:raise RuntimeError("Updated Guard did not restart from its installed location")
        output=run([app/"CLI/ThreatInterceptGuardCLI.exe","--version"],capture_output=True,text=True).stdout.strip()
        if output!=version:raise RuntimeError("Reopened installation has wrong version")
        # Close only the actual ephemeral installed process, using a normal window-close request.
        pid=int(found["ProcessId"])
        subprocess.run([ps,"-NoProfile","-NonInteractive","-Command",f"$p=Get-Process -Id {pid} -ErrorAction SilentlyContinue; if($p){{[void]$p.CloseMainWindow()}}"],check=True)
        for _ in range(20):
            if subprocess.run([ps,"-NoProfile","-NonInteractive","-Command",f"if(Get-Process -Id {pid} -ErrorAction SilentlyContinue){{exit 1}}"],capture_output=True).returncode==0:break
            time.sleep(.5)
        else:
            subprocess.run([str(sysroot/"taskkill.exe"),"/PID",str(pid),"/F"],check=True,capture_output=True)
        uninstall=Path(registry_record()["UninstallString"].strip('"'))
        if not uninstall.is_file() or uninstall.parent.resolve()!=app.resolve():raise RuntimeError("Unexpected update uninstaller path")
        run([uninstall,"/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART"])
        if marker.read_bytes()!=fixture:raise RuntimeError("Upgrade changed profile data")
        print("PASS: actual signed-manifest staging and Windows installer handoff, 0.3.10 -> "+version+", old installation upgraded, exact installed executable restarted, profile retained. Ephemeral CI fixture only.")
    finally:
        if marker.is_file() and marker.read_bytes()==fixture:marker.unlink();retained.rmdir()

def main():
    if os.name != "nt":
        raise RuntimeError("Native installer qualification requires Windows")
    version = json.loads((ROOT / "BUILD-MANIFEST.json").read_text(encoding="utf-8"))["version"]
    if not version or not all(p.isdigit() for p in version.split(".")):
        raise RuntimeError("Invalid installer version")
    compiler = Path(os.environ["GUARD_ISCC"]).resolve(strict=True)
    if compiler.name.lower() != "iscc.exe":
        raise RuntimeError("Expected the pinned official Inno Setup compiler")
    folder = f"ThreatIntercept-Guard-{version}-Windows-x64"
    output = ROOT / "release-output"
    archive = output / (folder + "-standalone.zip")
    expected = (archive.with_name(archive.name + ".sha256")).read_text(encoding="utf-8").split()[0]
    if sha(archive) != expected:
        raise RuntimeError("Qualified portable ZIP digest mismatch")
    setup = output / (folder + "-Setup.exe")
    with tempfile.TemporaryDirectory(prefix="guard-installer-ci-") as directory:
        work = Path(directory)
        payload, checks = unpack_qualified_payload(archive, folder, work)
        run([compiler, f"/DGuardVersion={version}", f"/DPayloadDir={payload}",
             f"/DGuardIcon={ROOT / 'guard/assets/guard.ico'}", f"/O{output}", PACK / "setup.iss"])
        if not setup.is_file():
            raise RuntimeError("Expected Windows .exe installer missing")
        qualify_install(setup, payload, checks, version, work)
        qualify_upgrade(setup, version, work)
    digest = sha(setup)
    setup.with_name(setup.name + ".sha256").write_text(digest + "  " + setup.name + "\n", encoding="ascii")
    print("Qualified installer:", setup.name, "bytes:", setup.stat().st_size, "SHA256:", digest)


if __name__ == "__main__":
    main()
