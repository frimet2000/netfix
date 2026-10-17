@echo off
REM ============================================================
REM  NetFix install verification cycle (requires elevation)
REM  install -> assert service/firewall/registry/UI -> uninstall
REM  -> assert clean removal. Always uninstalls (even on failure)
REM  so the machine ends in its original state.
REM  Exit code = number of failed assertions.
REM ============================================================
setlocal enabledelayedexpansion
set "FAIL=0"

echo [1/7] stopping any running netfix.exe instances...
taskkill /IM netfix.exe /F >nul 2>&1
timeout /t 2 /nobreak >nul

echo [2/7] running silent install...
call "%~dp0install.cmd" /SILENT
if errorlevel 1 (
  echo FAIL: install.cmd returned %ERRORLEVEL%
  set /a FAIL+=1
  goto :cleanup
)

echo [3/7] asserting install...
sc query NetFixAgent | findstr /I "RUNNING" >nul
if errorlevel 1 (echo FAIL: service NetFixAgent not RUNNING& set /a FAIL+=1) else (echo PASS: service RUNNING)

netsh advfirewall firewall show rule name="NetFix Agent Port" | findstr /I "NetFix" >nul
if errorlevel 1 (echo FAIL: firewall rule missing& set /a FAIL+=1) else (echo PASS: firewall rule exists)

reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetFix" /v DisplayName | findstr /I "NetFix" >nul
if errorlevel 1 (echo FAIL: uninstall registry key missing& set /a FAIL+=1) else (echo PASS: uninstall registry key exists)

if not exist "%ProgramFiles%\NetFix\netfix.exe" (echo FAIL: exe not copied& set /a FAIL+=1) else (echo PASS: exe in Program Files)

powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri http://127.0.0.1:47656/api/state -UseBasicParsing -TimeoutSec 10; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }"
if errorlevel 1 (echo FAIL: UI not answering on 127.0.0.1:47656& set /a FAIL+=1) else (echo PASS: UI answers /api/state)

echo [4/7] checking agent daemon log...
if exist "%ProgramData%\NetFix\netfix.log" (echo PASS: daemon log created) else (echo FAIL: no daemon log& set /a FAIL+=1)

:cleanup
echo [5/7] running silent uninstall...
call "%~dp0uninstall.cmd"
if errorlevel 1 (echo FAIL: uninstall.cmd returned !ERRORLEVEL!& set /a FAIL+=1)

echo [6/7] asserting removal...
sc query NetFixAgent >nul 2>&1
if not errorlevel 1 (echo FAIL: service still exists& set /a FAIL+=1) else (echo PASS: service removed)

netsh advfirewall firewall show rule name="NetFix Agent Port" | findstr /I "NetFix" >nul
if not errorlevel 1 (echo FAIL: firewall rule still exists& set /a FAIL+=1) else (echo PASS: firewall rule removed)

reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetFix" >nul 2>&1
if not errorlevel 1 (echo FAIL: registry key still exists& set /a FAIL+=1) else (echo PASS: registry key removed)

if exist "%ProgramFiles%\NetFix" (echo FAIL: Program Files dir still exists& set /a FAIL+=1) else (echo PASS: Program Files removed)

echo [7/7] result: !FAIL! failed assertion^(s^)
exit /b %FAIL%
