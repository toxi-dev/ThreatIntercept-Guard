#!/bin/sh
# A per-user application install, not an engine or privileged system install.
set -eu
cd -- "$(dirname -- "$0")"
python3 -c 'import tkinter,sys; assert sys.version_info >= (3,10)' || { echo 'Install Python 3.10+ and Tk first (python3-tk on Debian/Ubuntu).';exit 1; }
python3 - <<'PY'
from pathlib import Path
import shutil, os
from guard import background, login_startup, __version__
try:
 with background.maintenance():
  source=Path.cwd()
  dest=Path.home()/'.local/share/threatintercept-guard'/__version__
  if dest.exists():
   print(f'Version {__version__} already present:',dest)
  else:
   dest.parent.mkdir(parents=True,exist_ok=True)
   shutil.copytree(source,dest,ignore=shutil.ignore_patterns('*.pyc','__pycache__','*.zip','*.tar.gz'))
  try:login_startup.migrate_linux_install(__version__)
  except (OSError,ValueError) as e:print('Sign-in registration unchanged:',e)
  appdir=Path.home()/'.local/share/applications';appdir.mkdir(parents=True,exist_ok=True)
  desktop=appdir/'org.threatintercept.guard.desktop'
  def quoted(p):
   return '"'+str(p).replace('\\','\\\\').replace('"','\\"').replace('%','%%').replace('$','\\$').replace('`','\\`')+'"'
  icon=dest/'guard/assets/guard-icon.png'
  entry='[Desktop Entry]\nType=Application\nName=ThreatIntercept Guard\nComment=Local-first on-demand defensive scanning\nExec='+quoted(dest/'launch-guard.sh')+'\nIcon='+str(icon)+'\nTerminal=false\nCategories=System;Security;\n'
  desktop.write_text(entry,encoding='utf-8')
  print('Installed in your app menu as ThreatIntercept Guard; no privileged changes.')
except (OSError,ValueError,background.Busy) as e:
 print("Installation paused:",e)
 raise SystemExit(2)
PY
