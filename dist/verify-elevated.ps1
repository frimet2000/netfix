# Elevated wrapper for the NetFix install verification cycle.
# Writes results to elevated-verify.log next to this script.
# Windows PowerShell 5.1 compatible.
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$log = Join-Path $root "elevated-verify.log"
$cmd = Join-Path $here "verify-install.cmd"

$out = & cmd /c "`"$cmd`""
$code = $LASTEXITCODE
$lines = @("verify-install.cmd exit code: $code", "") + @($out)
$lines | Set-Content -Path $log -Encoding UTF8
exit $code