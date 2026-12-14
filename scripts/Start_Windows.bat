@echo off
rem LanDrop for Windows - starts the standalone Go build (no Python needed) and opens the web UI.
rem Looks for LanDrop.exe next to this script, or in ..\dist (repo layout).
setlocal
cd /d "%~dp0"
set "BIN="
if exist "LanDrop.exe" set "BIN=LanDrop.exe"
if not defined BIN if exist "..\dist\LanDrop.exe" set "BIN=..\dist\LanDrop.exe"
if not defined BIN (
  echo Could not find LanDrop.exe next to this script or in ..\dist.
  echo Build it first with scripts\build_go_all.sh, or use dist\LanDropNative.exe for the native-window app.
  pause
  exit /b 1
)
echo Starting LanDrop... close this window or press Ctrl+C to quit.
"%BIN%" %*
pause
