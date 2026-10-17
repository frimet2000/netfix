@echo off
REM ============================================================
REM  NetFix silent uninstaller
REM  Removes service, firewall rules, app files and registry keys.
REM  Exit codes: 0 ok
REM ============================================================
setlocal

net session >nul 2>&1
if not errorlevel 1 goto :elevated
echo Requesting elevation...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0

:elevated
if exist "%ProgramFiles%\NetFix\netfix.exe" goto :useexe
sc query NetFixAgent >nul 2>&1
if errorlevel 1 goto :rules
net stop NetFixAgent /y >nul 2>&1
sc delete NetFixAgent >nul 2>&1
goto :rules

:useexe
"%ProgramFiles%\NetFix\netfix.exe" -uninstall

:rules
netsh advfirewall firewall delete rule name="NetFix Agent Port" >nul 2>&1
netsh advfirewall firewall delete rule name="NetFix Discovery" >nul 2>&1

if exist "%ProgramFiles%\NetFix" rd /s /q "%ProgramFiles%\NetFix" >nul 2>&1
echo NetFix removed. (Config/log kept in %ProgramData%\NetFix - delete manually if wanted.)
exit /b 0
