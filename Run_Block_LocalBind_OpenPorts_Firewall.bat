@echo off
setlocal
title Block Inbound Ports for Local Bind Addresses
set "SCRIPT=%~dp0Block_LocalBind_OpenPorts_Firewall.ps1"

if not exist "%SCRIPT%" (
    echo ERROR: Could not find:
    echo "%SCRIPT%"
    echo Keep this BAT file in the same folder as the PS1 file.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
if errorlevel 1 (
    echo.
    echo The firewall tool exited with an error.
    pause
)
endlocal
