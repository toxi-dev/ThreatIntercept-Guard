#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
VENV="${RUNNER_TEMP:-/tmp}/guard-036-linux"
python3 -m venv "$VENV"
PY="$VENV/bin/python"
"$PY" -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: --require-hashes --no-deps -r packaging/linux/requirements-ci.txt
"$PY" -m pip check
export PYTHONDONTWRITEBYTECODE=1
"$PY" -m unittest discover -s tests -v
"$PY" tests/qualify_official_engine.py
mkdir -p release-output
GUARD_UI_SCREENSHOT="$PWD/release-output/Guard-0.3.17-desktop.png" xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/ui_smoke.py
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/reviewed_ui_smoke.py
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" -m unittest discover -s tests -p test_process_page.py
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/posture_ui_smoke.py
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export PYINSTALLER_CONFIG_DIR="$work/cache"
common=(--noconfirm --clean --onedir --noupx --distpath "$work/dist" --workpath "$work/work" --specpath "$work/spec")
"$PY" -m PyInstaller "${common[@]}" --name ThreatInterceptGuard --add-data "$PWD/guard/assets:guard/assets" Guard.pyw
"$PY" -m PyInstaller "${common[@]}" --name ThreatInterceptGuardCLI --add-data "$PWD/guard/assets:guard/assets" GuardCLI.py
folder="$work/ThreatIntercept-Guard-0.3.17-Linux-x64"
mkdir -p "$folder/CLI" "$folder/licenses"
cp -a "$work/dist/ThreatInterceptGuard/." "$folder/"
cp -a "$work/dist/ThreatInterceptGuardCLI/." "$folder/CLI/"
cp LICENSE "$folder/"
cp README.md "$folder/User-guide.md"
cp BUILD-MANIFEST.json "$folder/Source-build-manifest.json"
cat > "$folder/README.txt" <<'NOTICE'
ThreatIntercept Guard 0.3.17 — Linux x64 standalone
Extract the whole archive and run ./ThreatInterceptGuard (CLI/ThreatInterceptGuardCLI for terminal).
Built on Ubuntu 24.04 x64 with glibc 2.39. Other distros may require the portable Python source alternative.
Guard scans accessible files only. Live monitoring is opt-in. Keep OS protection enabled. The managed official ClamAV engine and definitions can be installed from Guard with your consent. Until ready, signature coverage is limited.
NOTICE
# Preserve package notices for compiled runtime libraries and Python/Tk, including
# PyInstaller's bootloader exception. Ubuntu-distributed source notices document
# all upstream licenses; no security tooling or system policy is changed.
for pkg in python3.12 libpython3.12-stdlib libpython3.12-minimal libpython3.12t64 python3-tk tk8.6 tcl8.6 libtk8.6 libtcl8.6 libssl3t64 libsqlite3-0 zlib1g libbz2-1.0 liblzma5 libffi8 libreadline8t64 libncursesw6 libexpat1 libuuid1 libx11-6 libxext6 libxft2 libxrender1 libxss1 libfontconfig1 libfreetype6 libpng16-16t64; do
  [ ! -f "/usr/share/doc/$pkg/copyright" ] || cp -L "/usr/share/doc/$pkg/copyright" "$folder/licenses/$pkg.txt"
done
find "$folder" -type f -name '*.so*' -print0 | while IFS= read -r -d '' so; do
  name="$(basename "$so")"; match="$(ldconfig -p | awk -v n="$name" '$1==n && !found {found=$NF} END {if(found)print found}')"
  [ -n "$match" ] || continue
  pkg="$(dpkg-query -S "$match" 2>/dev/null | head -1 | cut -d: -f1 || true)"
  if [ -n "$pkg" ] && [ -f "/usr/share/doc/$pkg/copyright" ]; then cp -L "/usr/share/doc/$pkg/copyright" "$folder/licenses/$pkg.txt"; fi
done
"$PY" - "$folder/licenses" <<'PY'
from pathlib import Path
import importlib.metadata as m,sys,shutil
out=Path(sys.argv[1])
for name in ("pyinstaller","altgraph","packaging","pyinstaller-hooks-contrib","setuptools"):
 d=m.distribution(name)
 for p in d.files or []:
  if "license" in p.name.lower() or p.name.lower().startswith("copying"):
   q=d.locate_file(p)
   if q.is_file():shutil.copyfile(q,out/(name+"-"+p.name))
PY
# An actual frozen launch, isolated from the runner's home, with no scan started.
mkdir -p "$work/qa-home"
env HOME="$work/qa-home" "$folder/CLI/ThreatInterceptGuardCLI" --version | grep '0.3.17'
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/linux_launch_smoke.py --home "$work/qa-home" --frozen --screenshot "$PWD/release-output/Guard-0.3.17-frozen-first-launch.png" "$folder/ThreatInterceptGuard"
mkdir -p "$work/qa-home-cache"
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/linux_launch_smoke.py --home "$work/qa-home-cache" --cache --frozen --screenshot "$PWD/release-output/Guard-0.3.17-frozen-cache-first-launch.png" "$folder/ThreatInterceptGuard"
(cd "$folder"; find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS.txt; sha256sum -c SHA256SUMS.txt >/dev/null)
archive="ThreatIntercept-Guard-0.3.17-Linux-x64-standalone.tar.gz"
tar -C "$work" -czf "release-output/$archive" "$(basename "$folder")"
(cd release-output; sha256sum "$archive" > "$archive.sha256")
# Portable source install archive, exact manifest covered files only.
"$PY" - <<'PY'
import json,tarfile,pathlib
base=pathlib.Path('.')
names=list(json.loads((base/'BUILD-MANIFEST.json').read_text())['source_sha256'])+['BUILD-MANIFEST.json','SOURCE-SHA256SUMS.txt']
with tarfile.open('release-output/ThreatIntercept-Guard-0.3.17-Linux-portable.tar.gz','w:gz') as tar:
 for name in sorted(names):tar.add(base/name,arcname='ThreatIntercept-Guard-0.3.17/'+name)
PY
(cd release-output; sha256sum ThreatIntercept-Guard-0.3.17-Linux-portable.tar.gz > ThreatIntercept-Guard-0.3.17-Linux-portable.tar.gz.sha256)

# Test the installed entry from the exact published portable archive.
mkdir -p "$work/portable-qa" "$work/portable-home"
tar -xzf "release-output/ThreatIntercept-Guard-0.3.17-Linux-portable.tar.gz" -C "$work/portable-qa"
env HOME="$work/portable-home" USERPROFILE="$work/portable-home" PATH="$VENV/bin:$PATH" "$work/portable-qa/ThreatIntercept-Guard-0.3.17/install-linux.sh"
xvfb-run -a -s '-screen 0 1280x900x24' "$PY" tests/linux_launch_smoke.py --home "$work/portable-home" --cache --desktop-entry "$work/portable-home/.local/share/applications/org.threatintercept.guard.desktop" --screenshot "$PWD/release-output/Guard-0.3.17-installed-first-launch.png"
