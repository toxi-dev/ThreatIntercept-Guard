from __future__ import annotations
import argparse, json, os, sys, threading
from pathlib import Path
from . import core, intel, monitor, background, updates, release_config, __version__
def main(argv=None):
    raw=sys.argv[1:] if argv is None else argv
    if len(raw)==2 and raw[0]=="--protection-worker":return background.worker_main(raw[1])
    if raw==["--login-protection"]:
        from .login_startup import login_main
        return login_main()
    p=argparse.ArgumentParser(prog="threatintercept-guard",description="Local-first on-demand file inspection. No automatic deletion or uploads.")
    p.add_argument("--version",action="version",version=__version__)
    sub=p.add_subparsers(dest="action")
    s=sub.add_parser("scan");s.add_argument("paths",nargs="*");m=s.add_mutually_exclusive_group();m.add_argument("--quick",action="store_true");m.add_argument("--full",action="store_true")
    s.add_argument("--privacy",action="store_true");s.add_argument("--engine",choices=("auto","daemon","cli","none"),default="auto");s.add_argument("--engine-path");s.add_argument("--report",type=Path,help="New local JSONL file with all per-file scan results; never overwrites");s.add_argument("--all",action="store_true",help="Print every individual result")
    s.add_argument("--history",action="store_true")
    e=sub.add_parser("engine");e.add_argument("--engine",choices=("auto","daemon","cli","none"),default="auto");e.add_argument("--engine-path")
    u=sub.add_parser("update-signatures");u.add_argument("--yes",action="store_true",help="Authorize installed official freshclam to contact update servers")
    q=sub.add_parser("quarantine");q.add_argument("path");q.add_argument("--confirm",action="store_true",help="Explicitly confirm a recoverable move after a fresh scan")
    setup=sub.add_parser("engine-setup");setup.add_argument("--yes",action="store_true",help="Download and configure official Guard-managed engine and malware signatures in per-user storage")
    sub.add_parser("quarantine-list");r=sub.add_parser("restore");r.add_argument("id");r.add_argument("--confirm",action="store_true")
    sub.add_parser("history");sub.add_parser("gui");sub.add_parser("defender-status");d=sub.add_parser("defender-scan");d.add_argument("path");d.add_argument("--confirm",action="store_true")
    u=sub.add_parser("update-defender");u.add_argument("--yes",action="store_true")
    sub.add_parser("intel-list");i=sub.add_parser("intel-import");i.add_argument("file");i.add_argument("--name",required=True);i.add_argument("--confirm",action="store_true")
    i=sub.add_parser("intel-remove");i.add_argument("name");i.add_argument("--confirm",action="store_true")
    i=sub.add_parser("intel-refresh-bazaar");i.add_argument("--yes",action="store_true")
    u=sub.add_parser("check-app-update");u.add_argument("--yes",action="store_true");u.add_argument("--download-dir",type=Path)
    for command in ("monitor","monitor-background"):
        mo=sub.add_parser(command);mo.add_argument("folders",nargs="*",help="Optional personal folders; omit to monitor all accessible local volumes");mo.add_argument("--confirmed-action",choices=("notify","quarantine","purge"),default="notify");mo.add_argument("--isolate-review",action="store_true");mo.add_argument("--no-native-notifications",action="store_true");mo.add_argument("--confirm",action="store_true");mo.add_argument("--confirm-delete",action="store_true");mo.add_argument("--observe-processes",action="store_true",help="Opt in to bounded whole-device process observation")
    sub.add_parser("monitor-status");stop=sub.add_parser("monitor-stop");stop.add_argument("--confirm",action="store_true")
    sub.add_parser("login-status");l=sub.add_parser("login-enable");l.add_argument("--confirm",action="store_true");l=sub.add_parser("login-disable");l.add_argument("--confirm",action="store_true")
    sub.add_parser("monitor-alerts");pu=sub.add_parser("purge");pu.add_argument("id");pu.add_argument("--confirm",action="store_true")
    a=p.parse_args(argv);cancel=threading.Event()
    try:
        if a.action in (None,"gui"):
            from .gui import launch
            launch();return 0
        if a.action=="engine":
            eng=core.choose_engine(a.engine,a.engine_path);print(eng.name,eng.version or "No verified external engine");return 0
        if a.action=="engine-setup":
            if not a.yes:print("Use --yes only if you authorize the verified vendor engine download and official signature refresh. No OS settings change.");return 2
            from . import managed_engine
            with background.maintenance():print(managed_engine.setup(cancel,lambda line:print(line,flush=True)))
            return 0
        if a.action=="update-signatures":
            if not a.yes:print("Use --yes only if you authorize installed official freshclam to contact ClamAV update servers.");return 2
            with background.maintenance():ok,detail=core.update_signatures(cancel)
            print(detail);return 0 if ok else 2
        if a.action=="update-defender":
            if not a.yes:print("Use --yes to run the installed vendor definition updater.");return 2
            ok,detail=core.defender_update(cancel);print(detail);return 0 if ok else 2
        if a.action=="intel-list":print(json.dumps(intel.sources(),indent=2));return 0
        if a.action=="intel-import":
            if not a.confirm:print("Use --confirm to import local review-only hash indicators.");return 2
            print(f"Imported {intel.import_file(a.file,a.name):,} indicators.");return 0
        if a.action=="intel-remove":
            if not a.confirm:print("Use --confirm to remove the selected local source.");return 2
            return 0 if intel.remove_source(a.name) else 2
        if a.action=="intel-refresh-bazaar":
            if not a.yes:print("Use --yes to download public metadata from abuse.ch; API key required and not stored.");return 2
            import getpass
            print(intel.update_bazaar(getpass.getpass("abuse.ch Auth-Key: "),cancel));return 0
        if a.action=="check-app-update":
            if not a.yes:print("Use --yes to contact the publisher's signed release channel.");return 2
            r=updates.check(cancel);print(json.dumps(r,indent=2))
            if a.download_dir and r['available']:print(updates.verified_download(r['artifact'],a.download_dir,cancel,release_config.ALLOWED_HOSTS))
            return 0
        if a.action=="defender-status":print(json.dumps(core.defender_status(),indent=2));return 0
        if a.action=="defender-scan":
            if not a.confirm:print("Explicit --confirm required. Defender existing cloud and real-time policies still apply.");return 2
            result=core.defender_custom_scan(a.path);print(json.dumps(result,ensure_ascii=True,indent=2));return 0 if result["returncode"]==0 else 2
        if a.action in ("monitor","monitor-background"):
            if not a.confirm:print("Use --confirm to explicitly enable accessible-device or selected-folder monitoring. No automatic startup.");return 2
            if a.confirmed_action=="purge" and not a.confirm_delete:print("Permanent confirmed deletion is irreversible. Use --confirm-delete only if you explicitly accept it.");return 2
            policy=monitor.Policy(tuple(Path(x) for x in a.folders),a.confirmed_action,a.isolate_review,not a.no_native_notifications,scope="folders" if a.folders else "device")
            if a.action=="monitor-background":
                background.start(policy,allow_purge=a.confirm_delete,observe_processes=a.observe_processes)
                print("Background protection requested. Use monitor-status to check coverage or monitor-stop --confirm to stop.")
                return 0
            return background.run_foreground(policy,lambda kind,detail:print(json.dumps({"event":kind,**detail},ensure_ascii=True),flush=True),cancel,allow_purge=a.confirm_delete,observe_processes=a.observe_processes)
        if a.action=="monitor-status":
            status=background.snapshot();print(json.dumps(status,ensure_ascii=True,indent=2));return 2 if status["phase"] in ("failed","unknown") else 0
        if a.action=="monitor-stop":
            if not a.confirm:print("Use --confirm to stop background protection.");return 2
            print("Stop requested; check monitor-status until protection is off." if background.request_stop() else "Protection is off.");return 0
        if a.action in ("login-status","login-enable","login-disable"):
            from . import login_startup
            if a.action=="login-status":print(json.dumps(login_startup.status(),indent=2));return 0
            if not a.confirm:print("Explicit --confirm required to change your per-user sign-in registration.");return 2
            print(json.dumps(login_startup.set_enabled(a.action=="login-enable"),indent=2));return 0
        if a.action=="monitor-alerts":print(json.dumps(monitor.read_alerts(),ensure_ascii=True,indent=2));return 0
        if a.action=="purge":
            if not a.confirm:print("Permanent confirmed quarantine deletion cannot be restored; explicit --confirm required.");return 2
            with background.maintenance():print(json.dumps(core.purge(a.id),ensure_ascii=True,indent=2))
            return 0
        if a.action=="history":print(json.dumps(core.read_history(),indent=2));return 0
        if a.action=="quarantine-list":print(json.dumps(core.quarantine_items(),indent=2));return 0
        if a.action=="restore":
            if not a.confirm:print("Restore can reintroduce malware. Use --confirm to explicitly authorize.");return 2
            print(json.dumps(core.restore(a.id),indent=2));return 0
        if a.action=="quarantine":
            if not a.confirm:print("Use --confirm to explicitly authorize a recoverable move after a new scan.");return 2
            with background.maintenance():
                item=core.inspect_file(Path(a.path),core.choose_engine(),cancel)
                print(json.dumps(item.as_dict(),ensure_ascii=True,indent=2))
                if not item.confirmed:print("Not a confirmed detection; no file moved.");return 2
                print(json.dumps(core.quarantine(item),ensure_ascii=True,indent=2));return 0
        if a.action=="scan":
            if a.paths and (a.quick or a.full):p.error("Use explicit paths OR --quick/--full")
            roots=core.quick_roots() if a.quick else core.full_roots() if a.full else a.paths
            if not roots:p.error("Select a path, --quick, or --full")
            engine=core.choose_engine(a.engine,a.engine_path)
            report=open(a.report,"x",encoding="utf-8") if a.report else None
            try:
                def emit(item,stats):
                    if report:report.write(json.dumps({"type":"file",**item.as_dict()},ensure_ascii=True)+"\n")
                    if a.all or item.status not in ("no_match","hash_only"):
                        print(f"{item.status.upper():12} {core.safe_display(item.path)}  {core.safe_display(item.signature or '; '.join(item.evidence))}")
                result=core.scan(roots,engine,cancel,emit,a.privacy)
                if report:report.write(json.dumps({"type":"summary",**result},ensure_ascii=True)+"\n")
                if a.history:core.record_history(result)
                print(json.dumps(result,ensure_ascii=True,indent=2))
                c=result["counts"]
                return 1 if c["detected"] else 2 if c["incomplete"] or c["errors"] or c["hash_only"] or c["skipped"] or c["review"] else 0
            finally:
                if report:report.close()
    except KeyboardInterrupt:
        cancel.set();print("Cancelled. No automatic file changes.",file=sys.stderr);return 130
    except Exception as e:
        print(f"Guard: {type(e).__name__}: {core.safe_display(str(e))}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
