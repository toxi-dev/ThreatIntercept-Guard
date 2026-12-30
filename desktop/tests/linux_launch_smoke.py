"""Verify the painted Linux desktop on an actual X server, not just process liveness.

Run only under a dedicated Xvfb display and an isolated HOME. The command is
the packaged GUI or the application's installed desktop Exec; no scan is run.
"""
from pathlib import Path
import argparse,ctypes as C,os,subprocess,tempfile,time,shlex

class XImage(C.Structure):
    _fields_=[("width",C.c_int),("height",C.c_int),("xoffset",C.c_int),("format",C.c_int),("data",C.c_void_p),("byte_order",C.c_int),("bitmap_unit",C.c_int),("bitmap_bit_order",C.c_int),("bitmap_pad",C.c_int),("depth",C.c_int),("bytes_per_line",C.c_int),("bits_per_pixel",C.c_int),("red_mask",C.c_ulong),("green_mask",C.c_ulong),("blue_mask",C.c_ulong)]
x=C.CDLL("libX11.so.6")
x.XOpenDisplay.argtypes=[C.c_char_p];x.XOpenDisplay.restype=C.c_void_p
x.XDefaultRootWindow.argtypes=[C.c_void_p];x.XDefaultRootWindow.restype=C.c_ulong
x.XGetImage.argtypes=[C.c_void_p,C.c_ulong,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_ulong,C.c_int];x.XGetImage.restype=C.POINTER(XImage)
x.XDestroyImage.argtypes=[C.POINTER(XImage)];x.XDestroyImage.restype=C.c_int
x.XCloseDisplay.argtypes=[C.c_void_p];x.XCloseDisplay.restype=C.c_int
def region(d,root,left,top,w,h):
    im=x.XGetImage(d,root,left,top,w,h,C.c_ulong(-1).value,2)
    if not im:raise RuntimeError("Unable to capture isolated Xvfb display")
    try:
        i=im.contents
        assert i.bits_per_pixel==32 and i.byte_order==0 and i.red_mask==0xff0000 and i.green_mask==0xff00 and i.blue_mask==0xff
        raw=C.string_at(i.data,i.bytes_per_line*h)
        # Sample one in sixteen pixels. Flat native panel colours and
        # actual foreground accents must appear in the content area.
        pixels=[raw[y*i.bytes_per_line+xx*4:y*i.bytes_per_line+xx*4+3] for y in range(0,h,4) for xx in range(0,w,4)]
        return pixels
    finally:x.XDestroyImage(im)
def bgr(color): return bytes.fromhex(color)[::-1]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--home",type=Path,required=True)
    p.add_argument("--cache",action="store_true")
    p.add_argument("--screenshot",type=Path)
    p.add_argument("--desktop-entry",type=Path)
    p.add_argument("--frozen",action="store_true")
    p.add_argument("command",nargs="*")
    a=p.parse_args()
    home=a.home.resolve();home.mkdir(parents=True,exist_ok=True)
    assert home!=Path.home() and home!=Path("/")
    cmd=a.command
    if a.desktop_entry:
        assert not cmd
        entry=a.desktop_entry.resolve()
        assert entry.is_relative_to(home)
        line=next(l[5:] for l in entry.read_text().splitlines() if l.startswith("Exec="))
        cmd=shlex.split(line)
    assert len(cmd)==1 and Path(cmd[0]).is_absolute(),cmd
    env=dict(os.environ,HOME=str(home),USERPROFILE=str(home),XDG_CACHE_HOME=str(home/".cache"),XDG_CONFIG_HOME=str(home/".config"),XDG_DATA_HOME=str(home/".local/share"),PYTHONDONTWRITEBYTECODE="1")
    if a.frozen:
        for name in ("PYTHONPATH","TCL_LIBRARY","TK_LIBRARY","LD_LIBRARY_PATH"):env.pop(name,None)
    if a.cache:
        state=home/".threatintercept-guard";state.mkdir(mode=0o700,exist_ok=True)
        (state/"web-domains.txt").write_text("".join(f"fixture{i}.guard-qa-domain.com\n" for i in range(130000)))
    d=x.XOpenDisplay(None);assert d
    root=x.XDefaultRootWindow(d)
    started=time.monotonic();shell_seen=None;dashboard_seen=None;last=None
    with tempfile.TemporaryFile() as logs:
        proc=subprocess.Popen(cmd,env=env,stdout=logs,stderr=logs)
        try:
            end=started+8
            while time.monotonic()<end:
                if proc.poll() is not None:
                    logs.seek(0);raise AssertionError(f"Actual GUI exited {proc.returncode}: {logs.read(2000)!r}")
                nav=region(d,root,5,100,100,300)
                content=region(d,root,150,145,850,500)
                if shell_seen is None and nav.count(bgr("15171D"))>100:shell_seen=time.monotonic()
                # Read real rendered body; the sidebar/background alone fails.
                last=(content.count(bgr("232A37")),content.count(bgr("1A1D25")),content.count(bgr("F5F6F9")),content.count(bgr("D1294A")))
                if last[0]>1000 and last[1]>1000 and last[2]>15 and last[3]>15:
                    if dashboard_seen is None:dashboard_seen=time.monotonic();end=dashboard_seen+.5
                    elif time.monotonic()>=end-.08:break
                else:dashboard_seen=None
                time.sleep(.04)
            assert dashboard_seen is not None,("actual content failed to paint",last)
            assert shell_seen is not None and dashboard_seen-shell_seen<=.75, ("blank main viewport after shell became visible",round(dashboard_seen-shell_seen,3) if shell_seen else None)
            if a.screenshot:subprocess.run(["import","-window","root",str(a.screenshot)],check=True)
            print("PASS actual graphical entry point",Path(cmd[0]).name,"cache",a.cache,"shell_ms",round(1000*(shell_seen-started),1) if shell_seen else None,"dashboard_ms",round(1000*(dashboard_seen-started),1),"painted_hero/panel/text/accent_samples",last,flush=True)
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            x.XCloseDisplay(d)
if __name__=="__main__":main()

