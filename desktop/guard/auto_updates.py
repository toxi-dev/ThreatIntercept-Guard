"""Opt-in signed app update notifications shared by GUI and detached protection.

No auto-download/install, telemetry or OS startup registration. Cached release
version/status is informational only; never use cache as install authority.
"""
from __future__ import annotations

import contextlib
import datetime
import math
import os
import stat
import subprocess
import threading
import time
from pathlib import Path
from . import core, background, monitor, updates, managed_engine, release_config, __version__

SCHEMA = 1
INTERVAL = 6 * 3600
RETRY_MIN = 15 * 60
MAX_RETRY = INTERVAL
POLL_INTERVAL = 45
PHASES = {"never","checking","available","current","unavailable","cancelled"}
NOTICES = {"none","requested","submitted","unavailable","manual"}
MAX_TIME = 4102444800


class Busy(RuntimeError):
    pass


def directory(create=False):
    base = core.abs_path(core.STATE)
    path = base / "app-update-checks"
    if not create and not path.exists() and not path.is_symlink():
        return None
    for parent in base.parents:
        if core.reparse(parent.lstat()):
            raise ValueError("Linked update-state ancestor refused")
    background._private_dir(base, create)
    return background._private_dir(path, create)


def _default():
    return {"schema":SCHEMA,"enabled":False,"generation":0,"phase":"never",
        "started":0.0,"checked":0.0,"due":0.0,"failures":0,
        "installed":"", "installed_code":0, "release":"", "release_code":0,
        "announced":"", "announced_code":0, "notice":"none"}


def _verify(row):
    if not isinstance(row,dict) or set(row)!=set(_default()) or type(row["schema"]) is not int or row["schema"]!=SCHEMA or type(row["enabled"]) is not bool:
        raise ValueError("Invalid automatic update configuration")
    if row["phase"] not in PHASES or row["notice"] not in NOTICES:
        raise ValueError("Invalid update phase")
    for key in ("started","checked","due"):
        if type(row[key]) not in (int,float) or not 0<=row[key]<=MAX_TIME or not math.isfinite(row[key]):
            raise ValueError("Invalid update timestamp")
    for key in ("generation","failures","installed_code","release_code","announced_code"):
        if type(row[key]) is not int or not 0<=row[key]<=2147483647:
            raise ValueError("Invalid update state code")
    if row["failures"]>8:
        raise ValueError("Invalid retry count")
    for ver,code in (("installed","installed_code"),("release","release_code"),("announced","announced_code")):
        if row[ver]:
            updates.version(row[ver])
            if not row[code]:raise ValueError("Invalid cached version code")
        elif row[ver]!="" or row[code]:raise ValueError("Invalid cached version")
    return row


def _read(base):
    path=base/"state.json"
    if not path.exists() and not path.is_symlink():return _default()
    return _verify(background._read(path))


def _write(base,row):
    background._write(base/"state.json",_verify(row))


@contextlib.contextmanager
def _gate(base):
    deadline=time.monotonic()+1.0
    while True:
        with background.lock(base/"gate.lock") as held:
            if held:
                yield
                return
        if time.monotonic()>=deadline:
            raise Busy("Update-check preferences are busy; retry shortly.")
        time.sleep(.025)


def snapshot():
    """Read-only display; a missing, invalid or untrusted config cannot opt in."""
    try:
        base=directory()
        row=_read(base) if base is not None else _default()
        active=False
        if base is not None and row["phase"]=="checking" and (base/"check.lock").is_file():
            with background.lock(base/"check.lock") as free:
                active=not free
        return {**row,"error":False,"checking_active":active}
    except (OSError,ValueError,TypeError):
        return {**_default(),"error":True}


def set_enabled(enabled: bool):
    """Call only from an explicit user control. Never contact the network here."""
    if type(enabled) is not bool:raise ValueError("Choose enabled or disabled")
    base=directory(create=enabled)
    if base is None:return snapshot()
    with _gate(base):
        row=_read(base)
        if enabled!=row["enabled"]:
            row["generation"]=(row["generation"]+1)%2147483647
            row["enabled"]=enabled
            if enabled:
                row["due"]=0.0
                row["failures"]=0
            elif row["phase"]=="checking":
                row["phase"]="cancelled"
            _write(base,row)
    return snapshot()


def _validate_observed_release(release):
    # The only production provider is updates.check(), which verifies signature,
    # product, platform, exact official asset URL, version/code and release size.
    # This additional validation guards the cache/notification fields.
    ver=release["version"];code=release["version_code"];available=release["available"]
    if type(available) is not bool or type(code) is not int or not 1<=code<=2147483647:
        raise ValueError("Invalid verified release")
    if available is not (updates.version(ver)>updates.version(__version__) and code>release_config.VERSION_CODE):
        raise ValueError("Unexpected release availability")
    if not available and (ver!=__version__ or code!=release_config.VERSION_CODE):
        raise ValueError("Unverified current version")
    return ver,code,available


def notify_native(version):
    """Submit a fixed text alert, never open URLs or run installers."""
    try:updates.version(version)
    except ValueError:return False
    exe=monitor.native_route()
    if not exe:return False
    title="ThreatIntercept Guard"
    message=f"Guard {version} is available. Open Guard and review Updates. Nothing has been installed."
    try:
        if os.name=="nt":
            script=("Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
                    "$n=New-Object Windows.Forms.NotifyIcon; $n.Icon=[Drawing.SystemIcons]::Information; "
                    "$n.Visible=$true; $n.BalloonTipTitle='ThreatIntercept Guard'; "
                    "$n.BalloonTipText='"+message+"'; $n.BalloonTipIcon=[Windows.Forms.ToolTipIcon]::Info; "
                    "$n.ShowBalloonTip(4000); Start-Sleep -Seconds 4; $n.Dispose()")
            args=[exe,"-NoProfile","-NonInteractive","-Command",script]
        else:
            args=[exe,"--app-name=ThreatIntercept Guard","--urgency=normal",title,message]
        result=subprocess.run(args,capture_output=True,timeout=8,creationflags=core.process_flags())
        return result.returncode==0
    except (OSError,ValueError,subprocess.SubprocessError):
        return False


def _execute(base,cancel,manual,checker,notify):
    if cancel.is_set():
        if manual:core.check_cancel(cancel)
        return None
    with background.lock(base/"check.lock") as acquired:
        if not acquired:
            if manual:raise Busy("Another Guard update check is already running. Wait and retry.")
            return None
        with _gate(base):
            row=_read(base)
            if not row["enabled"] and not manual:return None
            now=time.time()
            if now<0 or now>MAX_TIME:
                if manual:raise ValueError("Device clock is outside supported range")
                return None
            if not manual:
                # A rolled-back wall clock cannot trigger a request storm or
                # suppress checks indefinitely. Defer a bounded cycle once.
                if row["due"]>now+INTERVAL+300:
                    row["due"]=now+INTERVAL
                    if row["phase"]=="checking":row["phase"]="cancelled"
                    _write(base,row)
                    return None
                changed=(bool(row["installed"]) and (row["installed"]!=__version__ or row["installed_code"]!=release_config.VERSION_CODE))
                if row["due"]>now and not (changed and row["phase"]!="checking" and now>=row["checked"]+RETRY_MIN):return None
            generation=row["generation"]
            enabled=row["enabled"]
            if enabled:
                row["phase"]="checking"
                row["started"]=now
                # Reservation persists across crashes/restarts. A second
                # process cannot start a fresh request while this lock is held.
                row["due"]=now+RETRY_MIN
                _write(base,row)
        release=None
        error=None
        try:
            core.check_cancel(cancel)
            release=checker(cancel)
            ver,code,available=_validate_observed_release(release)
            core.check_cancel(cancel)
        except core.Cancelled as exc:
            error=exc
        except Exception as exc:
            # Automatic status never stores exception/URL/device data.
            error=exc
        announce=False
        if enabled:
            with _gate(base):
                row=_read(base)
                if row["enabled"] and row["generation"]==generation:
                    now=time.time()
                    row["checked"]=now
                    row["installed"]=__version__
                    row["installed_code"]=release_config.VERSION_CODE
                    if error is None:
                        row.update(phase="available" if available else "current",release=ver,release_code=code,
                                   failures=0,due=now+INTERVAL)
                        if available and code>row["announced_code"] and not cancel.is_set():
                            row["announced"]=ver;row["announced_code"]=code
                            # Reserve before submitting to suppress duplicates
                            # across GUI/background instances and after crashes.
                            row["notice"]="manual" if manual else "requested"
                            announce=not manual
                    else:
                        count=min(row["failures"]+1,8)
                        row.update(phase="cancelled" if isinstance(error,core.Cancelled) else "unavailable",
                                   release="",release_code=0,failures=count,
                                   due=now+min(MAX_RETRY,RETRY_MIN*2**(count-1)))
                    _write(base,row)
                elif not manual:
                    # Opt-out/opt-in while I/O ran: do not present old results.
                    return None
        if announce:
            delivered=False
            if not cancel.is_set():
                # Observe opt-out again immediately before notification.
                with _gate(base):
                    current=_read(base)
                    permitted=current["enabled"] and current["generation"]==generation
                if permitted:
                    try:delivered=bool(notify(ver))
                    except Exception:delivered=False
            with _gate(base):
                current=_read(base)
                if current["generation"]==generation and current["announced_code"]==code:
                    current["notice"]="submitted" if delivered else "unavailable"
                    _write(base,current)
        if manual:
            if error is not None:raise error
            return release
        return {"release":release if error is None else None,"status":snapshot()}


def run_due(cancel,checker=None,notify=None):
    """Run at most one opted-in check if due; never creates state when off."""
    try:
        base=directory()
        if base is None or not _read(base)["enabled"]:return None
        return _execute(base,cancel,False,checker or updates.check,notify or notify_native)
    except (OSError,ValueError,TypeError,Busy):
        return None


def manual_check(cancel,checker=None):
    """Existing explicit signed check, coordinated with automatic checks."""
    checker=checker or updates.check
    try:
        base=directory(create=True)
        _read(base)
    except (OSError,ValueError,TypeError):
        # Bad optional state must not disable explicit signed checks. Automatic
        # checks in this store fail closed; this still never writes settings.
        return checker(cancel)
    return _execute(base,cancel,True,checker,notify_native)


def worker(stop,on_result=lambda _value:None,wake=None):
    """Run in an independent daemon thread. Stop neither scans nor services."""
    while not stop.is_set():
        result=run_due(stop)
        if result is not None and not stop.is_set():
            on_result(result)
        if wake is None:
            stop.wait(POLL_INTERVAL)
        else:
            # Wake can request immediate evaluation after a user toggle. The
            # persisted due time and cross-process lock still bound network I/O.
            wake.wait(POLL_INTERVAL)
            wake.clear()


def status_text(row=None):
    row=snapshot() if row is None else row
    if row.get("error"):
        return "Automatic app update checks unavailable: private settings cannot be verified."
    if not row.get("enabled"):
        return "Automatic app update checks off. Manual signed checks remain available."
    if row["phase"]=="never":
        return "Automatic app update checks on · waiting for the first signed check."
    if row["phase"]=="checking":
        if not row.get("checking_active"):
            return "Automatic app update checks on · last check was interrupted; retry scheduled."
        return "Automatic app update checks on · checking the signed release channel."
    if row["phase"]=="cancelled":
        return "Automatic app update checks on · previous check interrupted; retry scheduled."
    checked=datetime.datetime.fromtimestamp(row["checked"],datetime.timezone.utc).astimezone().strftime("%d %b %Y %H:%M")
    if row["phase"]=="unavailable":
        return f"Automatic app update checks on · last check {checked} failed; retry scheduled. Latest version not established."
    if row["installed"]!=__version__ or row["installed_code"]!=release_config.VERSION_CODE:
        return f"Automatic app update checks on · last verified check {checked} was for a different installed version; next check scheduled."
    if row["phase"]=="available" and updates.version(row["release"])>updates.version(__version__):
        note=""
        if row["notice"]=="unavailable":note=" Native notification unavailable."
        elif row["notice"]=="submitted":note=" Notification submitted to the OS."
        return f"Last saved check reports version {row['release']} available at {checked}. Review or reverify the signed release in Updates before installing.{note}"
    return f"Automatic app update checks on · last verified check {checked}: version {row['release']} current."


def definition_status():
    """Actionable local age only; not a claim about vendor signature freshness."""
    try:
        if not managed_engine.defs_available():
            return "Managed ClamAV definitions are missing or unavailable. Use Set up / refresh Guard engine."
        d=managed_engine.database_dir();mtimes=[]
        for name in ("daily.cvd","daily.cld"):
            path=d/name
            try:
                st=path.lstat()
                if not core.reparse(st) and stat.S_ISREG(st.st_mode) and st.st_size>0:
                    mtimes.append(st.st_mtime)
            except FileNotFoundError:pass
        if not mtimes:raise ValueError("No readable daily definition marker")
        age=time.time()-max(mtimes)
        if not 0<=age<3660*86400:raise ValueError("Unknown definition file age")
        hours=int(age//3600)
        detail=f"Managed daily definition file last modified {hours//24}d {hours%24}h ago. This is local file age, not verified signature freshness."
        if hours>=48:detail+=" Refresh Guard engine after stopping live protection."
        return detail
    except (OSError,ValueError):
        return "Managed ClamAV definition file age unavailable. Refresh Guard engine when protection is stopped."
