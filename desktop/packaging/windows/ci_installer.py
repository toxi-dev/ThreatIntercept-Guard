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
    digest = sha(setup)
    setup.with_name(setup.name + ".sha256").write_text(digest + "  " + setup.name + "\n", encoding="ascii")
    print("Qualified installer:", setup.name, "bytes:", setup.stat().st_size, "SHA256:", digest)


if __name__ == "__main__":
    main()
