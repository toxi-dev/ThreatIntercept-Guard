"""Read-only, bounded device posture. No identifiers, settings changes or network calls.

The status model deliberately distinguishes confirmed enabled/disabled,
observations, attention and unknown. It never derives a whole-device score.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import ctypes
import json
import os
import re
import shutil
import subprocess
import queue
import threading
import sys
from . import core

@dataclass(frozen=True)
class Check:
    key: str
    title: str
    state: str
    value: str
    detail: str
    advice: str = ""

@dataclass(frozen=True)
class Snapshot:
    checked_at: str
    system: tuple[Check, ...]
    protection: tuple[Check, ...]

# Fixed local system queries. Only known profile names, booleans and status
# integers leave PowerShell; volume identifiers/key material are never emitted.
# Official cmdlets/methods, no elevation, provider calls time-limited.
WINDOWS_QUERY = r"""
$ErrorActionPreference='Stop'
$WarningPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$report=[ordered]@{firewall=@();secureBoot=$null;conversion=$null;protection=$null}
try {
  $report.firewall=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
    Where-Object {$_.Name -in @('Domain','Private','Public')} |
    Select-Object Name,@{Name='Enabled';Expression={$_.Enabled.ToString()}})
} catch {}
try { $secure=Confirm-SecureBootUEFI -ErrorAction Stop; if ($secure -is [bool]) {$report.secureBoot=$secure} } catch {}
try {
  $drive=$env:SystemDrive
  if ($drive -match '^[A-Za-z]:$') {
    $items=@(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter = '"+$drive+"'") -Property DriveLetter -ErrorAction Stop)
    if ($items.Count -eq 1) {
      $c=Invoke-CimMethod -InputObject $items[0] -MethodName GetConversionStatus -ErrorAction Stop
      $p=Invoke-CimMethod -InputObject $items[0] -MethodName GetProtectionStatus -ErrorAction Stop
      if ($c.ReturnValue -eq 0) {$report.conversion=[int]$c.ConversionStatus}
      if ($p.ReturnValue -eq 0) {$report.protection=[int]$p.ProtectionStatus}
    }
  }
} catch {}
$report | ConvertTo-Json -Compress -Depth 4
""".strip()
# Sources:
# https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile
# https://learn.microsoft.com/powershell/module/secureboot/confirm-securebootuefi
# https://learn.microsoft.com/windows/win32/secprov/getconversionstatus-win32-encryptablevolume
# https://learn.microsoft.com/windows/win32/secprov/getprotectionstatus-win32-encryptablevolume
# https://man7.org/linux/man-pages/man8/lsblk.8.html

def unknown(key,title,detail,advice=""):
    return Check(key,title,"unknown","Unknown",detail,advice)

def _json_command(args,timeout):
    try:
        # Fixed commands return only a handful of status fields. Ignore stderr:
        # exception text may contain machine-specific paths/identifiers.
        result=subprocess.run(args,capture_output=True,timeout=timeout,
                              creationflags=core.process_flags())
        if result.returncode or len(result.stdout)>32768:return {}
        obj=json.loads(result.stdout.decode("utf-8-sig"))
        return obj if isinstance(obj,dict) else {}
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):return {}

def windows_report():
    exe=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    return _json_command([str(exe),"-NoProfile","-NonInteractive","-Command",WINDOWS_QUERY],14)

def firewall_check(report):
    expected=("Domain","Private","Public")
    profiles={}
    for item in report.get("firewall",[]) if isinstance(report.get("firewall"),list) else []:
        if not isinstance(item,dict) or item.get("Name") not in expected:continue
        name=item["Name"];value=item.get("Enabled")
        val=True if value is True or value=="True" else False if value is False or value=="False" else None
        # A conflicting duplicate is ambiguous, not a confirmed status.
        profiles[name]=None if name in profiles else val
    desc=" · ".join(f"{n}: "+("on" if profiles.get(n) is True else "off" if profiles.get(n) is False else "unknown") for n in expected)
    if any(v is False for v in profiles.values()):
        return Check("firewall","Windows Firewall","attention","Profile disabled",desc+". Effective profile configuration only; individual rules are not inspected.","Review Firewall & network protection in Windows Security.")
    if all(profiles.get(n) is True for n in expected):
        return Check("firewall","Windows Firewall","enabled","All profiles enabled",desc+". Effective profile settings; this is not a traffic enforcement test.")
    return unknown("firewall","Windows Firewall",desc+". One or more profile states could not be verified.","Check Firewall & network protection in Windows Security.")

def secure_boot_check(value):
    if value is True:return Check("secure_boot","Secure Boot","enabled","Enabled","UEFI reports that Secure Boot is enabled.")
    if value is False:return Check("secure_boot","Secure Boot","attention","Disabled","UEFI reports that Secure Boot is disabled.","Check firmware/OS security settings when appropriate; Guard does not change them.")
    return unknown("secure_boot","Secure Boot","UEFI state was not exposed or the local account lacks read access.","Verify the Secure Boot state in system or firmware settings.")

def bitlocker_check(report):
    conversion=report.get("conversion");protection=report.get("protection")
    if type(conversion) is not int or type(protection) is not int:
        return unknown("encryption","System drive encryption","BitLocker status could not be queried with the current local permissions.","Review Device encryption or BitLocker settings in Windows.")
    if conversion==1 and protection==1:
        return Check("encryption","System drive encryption","enabled","BitLocker protected","The system volume reports fully encrypted with protection enabled. Other volumes were not checked.")
    if conversion==0 and protection==0:
        return Check("encryption","System drive encryption","attention","BitLocker not encrypting","The BitLocker provider reports the system volume fully decrypted. Other encryption products were not assessed.","Review Device encryption or BitLocker settings if appropriate.")
    if conversion==1 and protection==0:
        return Check("encryption","System drive encryption","attention","Protection off","BitLocker reports full encryption, but key protection is off. Other volumes were not checked.","Review why BitLocker protection is off before making changes.")
    if conversion in (2,3,4,5):
        phase={2:"Encryption in progress",3:"Decryption in progress",4:"Encryption paused",5:"Decryption paused"}[conversion]
        return Check("encryption","System drive encryption","attention",phase,"The system volume is not confirmed fully protected.","Review current BitLocker operation in Windows settings.")
    return unknown("encryption","System drive encryption","The reported BitLocker conversion/protection combination is not sufficiently clear.","Review system drive encryption in Windows settings.")

def defender_check(status):
    detail=core.defender_status_text(status)
    if not status.get("available"):
        return unknown("defender","Microsoft Defender","Windows did not provide Defender status.","Verify Virus & threat protection in Windows Security.")
    active=(status.get("mode")=="Normal (active)" and status.get("enabled") is True
            and status.get("realtime") is True and status.get("service") is True)
    if active:
        return Check("defender","Microsoft Defender","enabled","Real-time protection active",detail)
    # A passive Defender may coexist with a third-party antivirus. Do not
    # infer that the device lacks all real-time protection.
    if any(status.get(k) is False for k in ("enabled","realtime","service")) or status.get("mode") not in (None,"Normal (active)"):
        return Check("defender","Microsoft Defender","attention","Active status not confirmed",detail,"Review the active security provider in Windows Security; Guard does not replace it.")
    return unknown("defender","Microsoft Defender",detail,"Verify Virus & threat protection in Windows Security.")

def linux_secure_boot(path=Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")):
    try:
        with path.open("rb") as f:raw=f.read(6)
        # efivarfs exposes a 4-byte attributes prefix followed by the
        # one-byte SecureBoot variable defined by UEFI.
        if len(raw)==5 and raw[4] in (0,1):return secure_boot_check(bool(raw[4]))
    except OSError:pass
    return secure_boot_check(None)

def crypt_layer(obj):
    """Only mark positive evidence for a crypt mapping on the root chain.

    A crypto_LUKS filesystem label alone is insufficient to confirm active
    encryption, and missing evidence never establishes unencrypted storage.
    """
    if not isinstance(obj,dict) or not isinstance(obj.get("blockdevices"),list):return False
    stack=list(obj["blockdevices"]);seen=0
    while stack and seen<64:
        row=stack.pop();seen+=1
        if not isinstance(row,dict):continue
        if row.get("type")=="crypt":return True
        child=row.get("children")
        if isinstance(child,list):stack.extend(child[:64])
    return False

def linux_encryption():
    try:
        dev=os.stat("/").st_dev
        # Only the actual root backing block-device number is used to
        # address lsblk; never enumerate all disks or request NAME/PATH/UUID.
        source=Path("/dev/block")/f"{os.major(dev)}:{os.minor(dev)}"
        if not source.exists():raise OSError()
        command=next((str(p) for p in (Path("/usr/bin/lsblk"),Path("/bin/lsblk")) if p.is_file()),None)
        if not command:raise OSError()
        # TYPE is enough for verified dm-crypt layer; avoid probing filesystems.
        obj=_json_command([command,"--json","--tree","--inverse","--output","TYPE",str(source)],4)
        if crypt_layer(obj):
            return Check("encryption","Root storage encryption","observed","dm-crypt layer detected","A crypt mapping was verified in the backing chain for root storage. Other filesystems and volumes were not assessed.")
    except (OSError,ValueError):pass
    return unknown("encryption","Root storage encryption","No dm-crypt layer could be verified from readable root-storage topology. This is not proof of unencrypted storage.","Check your distribution's drive encryption settings; no other volumes were inspected.")

def os_summary():
    if os.name=="nt":
        try:
            v=sys.getwindowsversion()
            return f"Windows {v.major}.{v.minor} · build {v.build}"
        except (AttributeError,OSError):return "Windows"
    if sys.platform.startswith("linux"):
        identity={}
        try:
            with Path("/etc/os-release").open("r",encoding="utf-8",errors="replace") as f:
                for line in f.read(16384).splitlines():
                    key,sep,value=line.partition("=")
                    if sep and key in ("ID","VERSION_ID"):
                        value=value.strip().strip("\"'")
                        if re.fullmatch(r"[a-zA-Z0-9._-]{1,32}",value):identity[key]=value
        except OSError:pass
        kernel=None
        try:
            with Path("/proc/sys/kernel/osrelease").open("r",encoding="ascii",errors="replace") as f:kernel=re.match(r"^\d+(?:\.\d+){0,3}",f.read(64))
        except OSError:pass
        distro=identity.get("ID","Linux")
        name=(distro+" "+identity.get("VERSION_ID","")).strip()
        return name+" · Linux kernel "+(kernel.group(0) if kernel else "unknown")
    return "Unsupported operating system"

def linux_memory(path=Path("/proc/meminfo")):
    try:
        with path.open("r",encoding="ascii",errors="replace") as f:lines=f.read(16384).splitlines()
        values={}
        for line in lines:
            m=re.fullmatch(r"(MemTotal|MemAvailable):\s+(\d{1,15})\s+kB",line)
            if m:values[m.group(1)]=int(m.group(2))*1024
        total=values.get("MemTotal",0);avail=values.get("MemAvailable",-1)
        if 0<=avail<=total and total>0:return total,avail
    except (OSError,ValueError):pass
    return None

def windows_memory():
    class MemoryStatus(ctypes.Structure):
        _fields_=[("length",ctypes.c_uint32),("memory_load",ctypes.c_uint32),
                  ("total_phys",ctypes.c_uint64),("avail_phys",ctypes.c_uint64),
                  ("total_page",ctypes.c_uint64),("avail_page",ctypes.c_uint64),
                  ("total_virtual",ctypes.c_uint64),("avail_virtual",ctypes.c_uint64),
                  ("avail_extended",ctypes.c_uint64)]
    try:
        s=MemoryStatus();s.length=ctypes.sizeof(s)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)) and 0<=s.avail_phys<=s.total_phys and s.total_phys>0:
            return s.total_phys,s.avail_phys
    except (AttributeError,OSError,ValueError):pass
    return None

def gib(n):return f"{n/(1024**3):.1f} GiB"

def memory_check(reading):
    if not reading:return unknown("memory","Available memory","Physical-memory availability could not be read.")
    total,available=reading
    if type(total) is not int or type(available) is not int or not 0<=available<=total or total<=0:return unknown("memory","Available memory","The memory reading was invalid.")
    percent=round(available*100/total)
    low=available<1024**3
    return Check("memory","Available memory","attention" if low else "observed",f"{gib(available)} of {gib(total)} available",f"{percent}% currently available. Guard flags below 1 GiB as a resource-pressure reminder.","Close unused applications before a full scan." if low else "")

def system_disk_usage():
    try:
        root="/"
        if os.name=="nt":
            drive=os.environ.get("SystemDrive","")
            if not re.fullmatch(r"[A-Za-z]:",drive):return None
            root=drive+"\\"
            # DRIVE_FIXED. Do not query network/removable user volumes.
            if ctypes.windll.kernel32.GetDriveTypeW(root)!=3:return None
        disk=shutil.disk_usage(root)
        return disk.total,disk.free
    except (OSError,AttributeError,ValueError):return None

def disk_check(reading):
    if not reading:return unknown("storage","System storage","Available system/root volume space could not be read.")
    total,free=reading
    if type(total) is not int or type(free) is not int or not 0<=free<=total or total<=0:return unknown("storage","System storage","The storage reading was invalid.")
    percent=round(free*100/total)
    low=free<5*1024**3
    return Check("storage","System storage","attention" if low else "observed",f"{gib(free)} of {gib(total)} free",f"{percent}% free on the system/root volume. Guard flags below 5 GiB; other volumes are not checked.","Free space safely before signature downloads or package updates." if low else "")

def collect():
    """Snapshot taken only on page open/refresh; no persistence or network."""
    os_info=Check("os","Operating system","observed",os_summary(),"Local OS version/build information only; patch compliance is not inferred.")
    memory=memory_check(windows_memory() if os.name=="nt" else linux_memory() if sys.platform.startswith("linux") else None)
    disk=disk_check(system_disk_usage())
    if os.name=="nt":
        report=windows_report()
        protection=(defender_check(core.defender_status()),firewall_check(report),secure_boot_check(report.get("secureBoot")),bitlocker_check(report))
    elif sys.platform.startswith("linux"):
        protection=(
            unknown("firewall","Firewall policy","This unprivileged check does not inspect netfilter rules or infer enforcement from a daemon/service being present.","Verify firewall configuration in your distribution's local tools."),
            linux_secure_boot(),linux_encryption())
    else:
        protection=(unknown("platform","Protection settings","Read-only posture checks are supported on Windows and Linux only."),)
    return Snapshot(datetime.now(timezone.utc).isoformat(timespec="seconds"),(os_info,memory,disk),protection)


class Refresh:
    """At most one posture query at a time across page navigation."""
    def __init__(self):
        self.results=queue.Queue(maxsize=1);self.running=False
        self.snapshot=None;self.error=False
    def start(self):
        if self.running:return
        self.running=True;self.error=False
        def work():
            try:self.results.put((collect(),False))
            except Exception:
                # Do not expose OS exception strings; no private paths.
                self.results.put((None,True))
        threading.Thread(target=work,daemon=True,name="guard-device-health").start()
    def drain(self):
        try:result,error=self.results.get_nowait()
        except queue.Empty:return False
        self.running=False;self.error=error
        if result is not None:self.snapshot=result
        return True

