@echo off
rem LanDrop Browser Fallback launcher for Windows - needs Python 3 only.
setlocal
title LanDrop Browser Fallback
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
    py -3 landrop.py %*
    goto :end
)

where python >nul 2>nul
if %errorlevel%==0 (
    python landrop.py %*
    goto :end
)

echo.
echo Python 3 was not found on this computer.
echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
echo Then double-click Start_Browser_Windows.bat again.

:end
if errorlevel 1 (
    echo.
    echo LanDrop stopped with an error. See the message above.
)
echo.
pause
