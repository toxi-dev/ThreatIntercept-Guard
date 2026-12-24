@echo off
setlocal
cd /d "%~dp0"
where py.exe >nul 2>nul
if not errorlevel 1 (
  py -3 -c "import tkinter,sys; assert sys.version_info >= (3,10)" >nul 2>nul
  if not errorlevel 1 (
    start "" pyw -3 "%~dp0Guard.pyw"
    exit /b 0
  )
)
where python.exe >nul 2>nul
if not errorlevel 1 (
  python -c "import tkinter,sys; assert sys.version_info >= (3,10)" >nul 2>nul
  if not errorlevel 1 (
    start "" pythonw "%~dp0Guard.pyw"
    exit /b 0
  )
)
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
  if exist "%%D\pythonw.exe" (
    "%%D\python.exe" -c "import tkinter,sys; assert sys.version_info >= (3,10)" >nul 2>nul
    if not errorlevel 1 (
      start "" "%%D\pythonw.exe" "%~dp0Guard.pyw"
      exit /b 0
    )
  )
)
echo ThreatIntercept Guard requires Python 3.10+ from the official Python installer with Tcl/Tk enabled.
echo https://www.python.org/downloads/windows/
pause
exit /b 1
