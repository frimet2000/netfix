@echo off
REM ============================================================
REM  NetFix silent installer
REM  Usage:
REM    install.cmd            - install (opens UI afterwards)
REM    install.cmd /SILENT    - fully silent, no UI, log only
REM  Run from an elevated prompt for zero-prompt installs
REM  (e.g. pushed by GPO / RMM / PDQ). Otherwise a single
REM  UAC prompt appears to create the Windows service.
REM  Exit codes: 0 ok / 1 exe missing / 2 needs elevation /
REM              3 copy failed / 4 service install failed
REM ============================================================
setlocal
set "SILENT=0"
if /I "%~1"=="/SILENT" set "SILENT=1"
if /I "%~1"=="/silent" set "SILENT=1"
if /I "%~1"=="-silent" set "SILENT=1"

set "SRC=%~dp0netfix.exe"
set "DEST=%ProgramFiles%\NetFix"
set "LOG=%ProgramData%\NetFix\install.log"

if not exist "%SRC%" goto :noexe

REM --- elevation gate ---
net session >nul 2>&1
if not errorlevel 1 goto :elevated
if "%SILENT%"=="1" goto :needadmin
echo Requesting elevation...
if "%*"=="" goto :elev_plain
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs -ArgumentList '%*'"
exit /b 0
:elev_plain
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:needadmin
echo [ERROR] /SILENT requires an elevated prompt. Right-click - Run as administrator.
exit /b 2

:noexe
echo [ERROR] netfix.exe not found next to install.cmd
exit /b 1

REM --- actual install (elevated) ---
:elevated
if not exist "%DEST%" mkdir "%DEST%"
copy /Y "%SRC%" "%DEST%\netfix.exe" >nul
if errorlevel 1 goto :copyfail

"%DEST%\netfix.exe" -install >> "%LOG%" 2>&1
if errorlevel 1 goto :svcfail

if "%SILENT%"=="0" start "" http://127.0.0.1:47656
echo NetFix installed: service NetFixAgent running, UI http://127.0.0.1:47656
exit /b 0

:copyfail
echo [ERROR] copy failed
exit /b 3

:svcfail
echo [ERROR] service install failed, see %LOG%
exit /b 4
