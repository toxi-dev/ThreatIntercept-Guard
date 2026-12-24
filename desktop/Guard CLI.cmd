@echo off
setlocal
cd /d "%~dp0"
where py.exe >nul 2>nul
if not errorlevel 1 (
 py -3 -m guard %*
 exit /b
)
where python.exe >nul 2>nul
if not errorlevel 1 (
 python -m guard %*
 exit /b
)
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
 if exist "%%D\python.exe" (
  "%%D\python.exe" -m guard %*
  exit /b
 )
)
echo Python 3.10+ is required.
exit /b 1
