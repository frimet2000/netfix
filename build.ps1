# Builds dist\netfix.exe + signed manifest and dist\NetFixSetup.exe.
#
# Versioning: version.json holds MAJOR.MINOR and a hash of the source. When
# the source changed since the last build the version goes up by one minor
# step (1.0 -> 1.1 -> 1.2 ...); an unchanged rebuild keeps its version.
#
# Auto-update: the build is signed with the release key in
# %USERPROFILE%\.netfix\update-signing.key (created on first run — back it
# up). If NetFix is installed on this computer and older, the new build is
# handed to it; it then spreads to every other NetFix computer by itself.
#
# Compatible with Windows PowerShell 5.1 (no PS7-only operators).
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Invoke-Native([string]$what, [scriptblock]$cmd) {
    # Native tools report progress on stderr; don't let PS 5.1 turn that into errors.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $out = & $cmd } finally { $ErrorActionPreference = $prev }
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit $LASTEXITCODE" }
    return $out
}

Write-Host "Vetting..." -ForegroundColor Cyan
Invoke-Native "go vet" { go vet ./... } | Out-Null

Write-Host "Testing..." -ForegroundColor Cyan
Invoke-Native "go test" { go test ./... } | Out-Host

New-Item -ItemType Directory -Force -Path dist | Out-Null
$rel = Join-Path $env:TEMP "netfix-release.exe"
Invoke-Native "build release tool" { go build -o $rel ./cmd/release } | Out-Null

$pub = (Invoke-Native "release keygen" { & $rel keygen } | Select-Object -Last 1).Trim()
$ver = (Invoke-Native "release version" { & $rel version } | Select-Object -Last 1).Trim()
Write-Host "Version $ver" -ForegroundColor Green

$ld = "-s -w -X netfix/internal/config.Version=$ver -X netfix/internal/update.PublicKey=$pub"

Write-Host "Building dist\netfix.exe ($ver)..." -ForegroundColor Cyan
Invoke-Native "go build netfix" { go build -trimpath -ldflags $ld -o dist/netfix.exe ./cmd/netfix } | Out-Null
Invoke-Native "sign" { & $rel sign -version $ver dist/netfix.exe } | Out-Null

Write-Host "Building dist\NetFixSetup.exe ($ver)..." -ForegroundColor Cyan
Copy-Item dist/netfix.exe cmd/setup/payload/netfix.exe -Force
Copy-Item dist/netfix.manifest.json cmd/setup/payload/netfix.manifest.json -Force
try {
    Invoke-Native "go build setup" { go build -trimpath -ldflags "$ld -H windowsgui" -o dist/NetFixSetup.exe ./cmd/setup } | Out-Null
} finally {
    Remove-Item cmd/setup/payload/netfix.exe, cmd/setup/payload/netfix.manifest.json -Force -ErrorAction SilentlyContinue
}

# Hand the build to the NetFix installed on this computer (if any). It checks
# the signature itself, installs, restarts, and its peers follow.
try {
    $st = Invoke-RestMethod http://127.0.0.1:47656/api/state -TimeoutSec 3
    if ([version]$st.version -lt [version]$ver) {
        $body = @{ path = (Resolve-Path dist/netfix.exe).Path } | ConvertTo-Json
        Invoke-RestMethod -Method Post http://127.0.0.1:47656/api/update/stage -Body $body -ContentType "application/json" -TimeoutSec 60 | Out-Null
        Write-Host "Local NetFix $($st.version) -> ${ver}: installed; other computers will update from it." -ForegroundColor Green
    } else {
        Write-Host "Local NetFix already at $($st.version)." -ForegroundColor DarkGray
    }
} catch {
    Write-Host "No NetFix agent on this computer to update (install dist\NetFixSetup.exe on one computer; the rest follow)." -ForegroundColor DarkGray
}

Write-Host "Package contents:" -ForegroundColor Green
Get-ChildItem dist | Select-Object Name, Length | Format-Table -AutoSize | Out-Host
Write-Host "Install (double-click):      dist\NetFixSetup.exe" -ForegroundColor Yellow
Write-Host "Silent (elevated / RMM):     dist\NetFixSetup.exe /silent /KEY=<shared-secret>" -ForegroundColor Yellow
Write-Host "Uninstall:                   dist\NetFixSetup.exe /uninstall [/silent]" -ForegroundColor Yellow
exit 0
