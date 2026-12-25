#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import tkinter; import sys; assert sys.version_info >= (3,10)' >/dev/null 2>&1; then
    printf '%s\n' 'ThreatIntercept Guard requires Python 3.10+ and Tk (Debian/Ubuntu: python3-tk).' >&2
    exit 1
fi
if [ "$#" -eq 1 ] && [ "$1" = "--login-protection" ]; then
    exec python3 -m guard --login-protection
fi
exec python3 -m guard gui
