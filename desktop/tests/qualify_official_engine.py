"""Native vendor binary qualification on a disposable runner. No actual malware."""
import hashlib,subprocess,tempfile,threading,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from guard import managed_engine as m,core
def main():
    pkg=m.package();cancel=threading.Event()
    with tempfile.TemporaryDirectory(prefix="guard-official-qa-") as directory:
        base=Path(directory);archive=base/pkg["name"];dest=base/"vendor"
        m.download(pkg,archive,cancel,lambda text:print(text,flush=True))
        m.unpack(archive,dest,pkg,cancel)
        env=m.environment(dest)
        cfg=base/"freshclam.conf";cfg.write_text("DatabaseMirror database.clamav.net\nChecks 12\nTestDatabases yes\n")
        for name in (pkg["bin"],pkg["freshclam"]):
            args=[str(dest/name),"--version"]
            if name==pkg["freshclam"]:args.append("--config-file="+str(cfg))
            r=subprocess.run(args,env=env,cwd=dest,capture_output=True,text=True,timeout=25)
            print(name,r.returncode,r.stdout.strip(),r.stderr.strip());assert r.returncode==0 and core.safe_display(r.stdout).startswith("ClamAV "+m.VERSION)
        db=base/"fixture-db";db.mkdir()
        marker=b"Harmless Guard native test fixture. It is not executable or malicious."
        (db/"harmless.hdb").write_text(hashlib.md5(marker).hexdigest()+":"+str(len(marker))+":Guard.Harmless.Test\n")
        # Custom test signatures are allowed only in this isolated test, never
        # managed production scanning (official-db-only).
        engine=core.CliEngine(dest/pkg["bin"],database=db,env=env)
        file=base/"fixture.txt";file.write_bytes(marker)
        with file.open("rb") as f:result=engine.scan(f,cancel,len(marker))
        assert result.status=="detected" and "Guard.Harmless.Test" in result.label and file.read_bytes()==marker,result
        try:core.CliEngine(dest/pkg["bin"],database=db,env=env,managed=True)
        except ValueError:pass # unsigned fixture DB must not qualify as ready.
        else:raise AssertionError("Managed engine accepted unsigned fixture-only DB")
        print("PASS: verified exact upstream engine bytes, native engine and updater launch, harmless local detection, unsigned-only database refused.")
if __name__=="__main__":main()
