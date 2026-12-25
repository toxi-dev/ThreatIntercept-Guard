"""Explicit per-user desktop login registration, separate from a running session.

Only the installed Guard launcher and a fixed notify-only policy are admissible.
No boot service, privileged registration, shell commands, policy mutations,
or automatic remediation. A registration is not proof the OS started a worker.
"""
from __future__ import annotations
import os, re, stat, sys, tempfile
from pathlib import Path
from . import core, background, monitor, __version__

NAME="ThreatInterceptGuard"
RUN_KEY=r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY=r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{7525B4C0-61DD-4F86-8658-C5D5854E80BA}_is1"
ENTRY="org.threatintercept.guard.protection.desktop"
VERSION=re.compile(r"\d+\.\d+\.\d+\Z")
ARG="--login-protection"

def _normal():
    if core.elevated():raise PermissionError("Sign-in protection registration is only available to your normal, non-elevated user.")

def _linux_root():
    return Path.home()/".local/share/threatintercept-guard"

def _linux_launcher(version= None):
    version=__version__ if version is None else version
    if not VERSION.fullmatch(version):raise ValueError("Invalid installed version")
    return _linux_root()/version/"launch-guard.sh"

def _autostart_file():
    config=os.environ.get("XDG_CONFIG_HOME")
    base=Path(config) if config and Path(config).is_absolute() else Path.home()/".config"
    return base/"autostart"/ENTRY

def _safe_parents(path):
    for p in path.parents:
        if p.exists() or p.is_symlink():
            s=p.lstat()
            if core.reparse(s) or not stat.S_ISDIR(s.st_mode):raise ValueError("Linked/non-directory startup ancestor refused")
            if os.name!="nt" and core.is_under(p,Path.home()) and (s.st_uid!=os.geteuid() or s.st_mode&0o022):raise PermissionError("Startup ancestor is not safely user-controlled")

def _validate_linux_file(path, executable=False):
    _safe_parents(path)
    s=path.lstat()
    if core.reparse(s) or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or s.st_mode&0o022:
        raise PermissionError("Unsafe startup file; not changed")
    if executable and not os.access(path,os.X_OK):raise PermissionError("Installed launcher not executable")

def _desktop_encode(path):
    # Desktop Entry Exec is neither shell nor Python syntax. Limit unusual
    # characters rather than making an ambiguous command with field codes.
    raw=str(path)
    if any(c in raw for c in "\r\n\t%\\\"$\x60") or not path.is_absolute():raise ValueError("Unsupported launcher path for safe login registration")
    return '"'+raw+'"'

def _linux_entry(version=None):
    target=_desktop_encode(_linux_launcher(version))
    return ("[Desktop Entry]\nType=Application\nName=ThreatIntercept Guard protection\n"
            "Comment=Opt-in background file protection (notification only)\n"
            f"Exec={target} {ARG}\nTerminal=false\n").encode("utf-8")

def _linux_read():
    path=_autostart_file()
    _safe_parents(path)
    if not path.exists() and not path.is_symlink():return None
    _validate_linux_file(path)
    with path.open("rb") as f:raw=f.read(8193)
    if len(raw)>8192:raise ValueError("Unexpected startup entry")
    return raw

def _linux_recognize(raw):
    if raw is None:return None
    # Match the entire generated entry; preserve manually edited/foreign files.
    pattern=rb'/(\d+\.\d+\.\d+)/launch-guard\.sh'
    m=re.search(pattern,raw)
    if m:
        version=m.group(1).decode("ascii")
        if raw==_linux_entry(version):return version
    return None

def _linux_write(raw,expected):
    path=_autostart_file()
    if _linux_read()!=expected:raise ValueError("Startup entry changed; not overwritten")
    path.parent.mkdir(parents=True,exist_ok=True)
    _safe_parents(path)
    s=path.parent.lstat()
    if s.st_uid!=os.geteuid() or s.st_mode&0o022:raise PermissionError("Autostart directory is not safely user-controlled")
    fd,tmp=tempfile.mkstemp(prefix=".guard-login-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:stream.write(raw)
        if _linux_read()!=expected:raise ValueError("Startup entry changed; not overwritten")
        if expected is None:
            os.link(tmp,path) # no replace if another entry appeared
        else:os.replace(tmp,path)
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass

def _windows_target():
    local=os.environ.get("LOCALAPPDATA")
    if not local or not Path(local).is_absolute():raise ValueError("Windows local app-data location unavailable")
    path=Path(local)/"Programs/ThreatIntercept Guard/ThreatInterceptGuard.exe"
    if any(c in str(path) for c in '"\r\n'):raise ValueError("Invalid executable path")
    return path

def _windows_command():
    command=f'"{_windows_target()}" {ARG}'
    if len(command)>260:raise ValueError("Installed path exceeds Windows Run-command limit")
    return command

def _windows_read():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY) as key:return winreg.QueryValueEx(key,NAME)
    except FileNotFoundError:return None

def _windows_installed():
    import winreg
    target=_windows_target()
    if not getattr(sys,"frozen",False) or core.abs_path(sys.executable) not in (target,target.parent/"CLI/ThreatInterceptGuardCLI.exe"):return False
    _safe_parents(target)
    st=target.lstat()
    if core.reparse(st) or not stat.S_ISREG(st.st_mode):return False
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,UNINSTALL_KEY) as key:
        location,kind=winreg.QueryValueEx(key,"InstallLocation")
    return kind==winreg.REG_SZ and core.abs_path(location)==target.parent

def _linux_installed():
    launch=_linux_launcher()
    _validate_linux_file(launch,True)
    return Path(__file__).absolute().parents[1]==launch.parent

def _installed():
    try:return _windows_installed() if os.name=="nt" else _linux_installed()
    except (OSError,ValueError):return False

def status():
    """Report registration, not a guarantee of OS execution or active protection."""
    try:
        if os.name=="nt":
            import winreg
            raw=_windows_read()
            state="off" if raw is None else "enabled" if raw==(_windows_command(),winreg.REG_SZ) else "changed"
        else:
            raw=_linux_read();version=_linux_recognize(raw)
            state="off" if raw is None else "enabled" if version==__version__ else "stale" if version else "changed"
        eligible=not core.elevated() and _installed()
        return {"state":state,"eligible":eligible,"detail":{
            "off":"Not registered for sign-in.",
            "enabled":"Registered for sign-in (notification-only profile). OS startup settings may suppress execution.",
            "stale":"Registration belongs to a different installed version. Run the current Linux installer to migrate it.",
            "changed":"A different or manually edited entry exists. Guard will not modify it."
        }[state]}
    except (OSError,ValueError) as e:
        return {"state":"unavailable","eligible":False,"detail":str(e)}

def set_enabled(enabled):
    _normal()
    if type(enabled) is not bool:raise ValueError("Explicit true/false required")
    if enabled and not _installed():raise ValueError("Install Guard using its normal per-user installer first. Portable builds cannot register sign-in protection.")
    if os.name=="nt":
        import winreg
        desired=(_windows_command(),winreg.REG_SZ);raw=_windows_read()
        if raw not in (None,desired):raise ValueError("Startup entry was changed; not modified")
        if enabled and raw is None:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_QUERY_VALUE|winreg.KEY_SET_VALUE) as key:
                if _windows_read() is not None:raise ValueError("Startup entry changed; not modified")
                winreg.SetValueEx(key,NAME,0,winreg.REG_SZ,desired[0])
        elif not enabled and raw==desired:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_QUERY_VALUE|winreg.KEY_SET_VALUE) as key:
                if winreg.QueryValueEx(key,NAME)!=desired:raise ValueError("Startup entry changed; not removed")
                winreg.DeleteValue(key,NAME)
    else:
        raw=_linux_read()
        if raw is not None and _linux_recognize(raw) is None:raise ValueError("Startup entry was changed; not modified")
        if enabled and raw is not None and _linux_recognize(raw)!=__version__:raise ValueError("A different version is registered; run the current installer first")
        if enabled and raw is None:_linux_write(_linux_entry(),raw)
        elif not enabled and raw is not None:
            if _linux_read()!=raw:raise ValueError("Startup entry changed; not removed")
            _autostart_file().unlink()
    return status()

def migrate_linux_install(version):
    """Called under install maintenance only; never opt in on a new install."""
    if os.name=="nt" or core.elevated():return
    raw=_linux_read()
    if raw is None:return
    prior=_linux_recognize(raw)
    if not prior:raise ValueError("Manually edited sign-in entry remains unchanged; review it in your desktop startup settings.")
    if prior!=version:
        _validate_linux_file(_linux_launcher(version),True)
        _linux_write(_linux_entry(version),raw)

def login_main():
    """Called by the exact installed login entry; do not act when disabled."""
    try:
        _normal()
        current=status()
        if not current["eligible"] or current["state"]!="enabled":return 2
        if background.snapshot()["active"]:return 0
        # Always review-only. A previous manual policy or process opt-in is
        # deliberately not loaded or inherited at login.
        background.start(monitor.Policy((),"notify",False,True,scope="device"),
                         allow_purge=False,observe_processes=False)
        return 0
    except background.Busy:return 0
    except (OSError,ValueError):return 2
