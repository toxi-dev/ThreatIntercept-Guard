"""Native ACL qualification only on freshly generated harmless files on hosted runner."""
from __future__ import annotations
import csv, os, re, subprocess, tempfile, hashlib, threading
from pathlib import Path
from unittest.mock import patch
from guard import core

def run(cmd):
    p=subprocess.run(cmd,capture_output=True,text=True,check=True,timeout=20)
    return p.stdout

def main():
    if os.name!='nt':raise RuntimeError('Native Windows ACL qualification requires Windows')
    sysroot=Path(os.environ['SystemRoot'])/'System32';icacls=str(sysroot/'icacls.exe');whoami=str(sysroot/'whoami.exe')
    sid=list(csv.reader(run([whoami,'/user','/fo','csv','/nh']).splitlines()))[0][-1]
    if not re.fullmatch(r'S-1-(?:\d+-)+\d+',sid):raise RuntimeError('Cannot identify expected test runner SID')
    def private(path,directory=False):
        rights='(OI)(CI)F' if directory else 'F'
        run([icacls,str(path),'/setowner','*'+sid]);run([icacls,str(path),'/grant:r','*'+sid+':'+rights,'*S-1-5-18:'+rights,'*S-1-5-32-544:'+rights]);run([icacls,str(path),'/inheritance:r'])
        if not core.windows_owned_by_current_user(path):raise RuntimeError('Private ACL fixture refused; native qualification failed')
    class FixtureEngine(core.Engine):
        name='Synthetic QA provider only';version='not real malware'
        def scan(self,f,cancel,size):return core.EngineResult('detected','Synthetic.QA.confirmed')
    with tempfile.TemporaryDirectory(prefix='guard-acl-qualification-') as tmp:
        home=Path(tmp);private(home,True);downloads=home/'Downloads';downloads.mkdir();private(downloads,True)
        p=downloads/'qa-harmless.txt';p.write_bytes(b'Harmless ACL test, not a program');private(p)
        bad=downloads/'qa-shared.txt';bad.write_bytes(b'Harmless shared ACL fixture');private(bad)
        run([icacls,str(bad),'/grant','*S-1-5-32-545:(M)'])
        if core.windows_owned_by_current_user(bad):raise RuntimeError('Broad Users modify grant was not rejected')
        with patch.object(Path,'home',return_value=home),patch.object(core,'STATE',home/'guard-state'),patch.object(core,'elevated',return_value=False):
            # Patch elevation only for these harmless, newly generated fixtures on CI.
            shared=core.inspect_file(bad,FixtureEngine(),threading.Event())
            try:core.quarantine(shared,approved_roots=(downloads,))
            except (OSError,ValueError):pass
            else:raise RuntimeError('Shared ACL file was moved')
            if not bad.exists():raise RuntimeError('Shared fixture missing')
            item=core.inspect_file(p,FixtureEngine(),threading.Event());q=core.quarantine(item,approved_roots=(downloads,))
            if p.exists() or q['status']!='quarantined':raise RuntimeError('Confirmed private file isolation failed')
            # Some hosted elevated runners assign newly created objects to Administrators.
            # Set owner/ACL only on generated quarantine fixture before testing actual purge check.
            qdir=core.quarantine_root()/q['id'];private(qdir,True);private(qdir/'payload.quarantine')
            result=core.purge(q['id'])
            if result['status']!='purged' or (qdir/'payload.quarantine').exists() or not bad.exists():raise RuntimeError('Scoped confirmed purge failed')
            r=downloads/'qa-review.txt';r.write_bytes(b'Harmless review fixture');private(r)
            item=core.inspect_file(r,core.Engine(),threading.Event());item.status='review';item.evidence=['Local indicator match: synthetic QA only'];item.confirmed=False
            q=core.quarantine(item,allow_review=True,approved_roots=(downloads,));qdir=core.quarantine_root()/q['id']
            try:core.purge(q['id'])
            except (OSError,ValueError):pass
            else:raise RuntimeError('Unconfirmed review purge was permitted')
            core.restore(q['id']);assert r.read_bytes()==b'Harmless review fixture'
        print('PASS: native Windows owner/DACL checks; unrelated Users modify grant refused; synthetic confirmed isolate/purge; review isolation/restore, purge refused. No real malware or other files.')
if __name__=='__main__':main()
