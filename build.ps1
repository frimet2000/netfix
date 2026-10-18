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

# Windows resources: version info (company, product, description, version),
# an application manifest and the NetFix icon, compiled into a .syso that
# "go build" links in. Unsigned exes without this metadata look anonymous to
# antivirus heuristics; with it they identify themselves.
$winres = "github.com/tc-hib/go-winres@v0.3.3"
function New-Resources([string]$pkgDir, [string]$orig, [string]$desc) {
    $fv = "$ver.0.0"
    $spec = [ordered]@{
        RT_GROUP_ICON = @{ APP = @{ "0000" = "../../internal/install/netfix.ico" } }   # relative to the spec file
        RT_MANIFEST   = @{ "#1" = @{ "0409" = [ordered]@{
            identity            = @{ name = "NetFix." + [IO.Path]::GetFileNameWithoutExtension($orig); version = $fv }
            description         = $desc
            "minimum-os"        = "win7"
            "execution-level"   = "as invoker"
            "dpi-awareness"     = "system"
        } } }
        RT_VERSION    = @{ "#1" = @{ "0000" = [ordered]@{
            fixed = @{ file_version = $fv; product_version = $fv }
            info  = @{ "0409" = [ordered]@{
                CompanyName      = "NetFix"
                FileDescription  = $desc
                FileVersion      = $ver
                InternalName     = $orig
                LegalCopyright   = "Copyright (c) 2026 NetFix contributors"
                OriginalFilename = $orig
                ProductName      = "NetFix"
                ProductVersion   = $ver
                Comments         = "https://github.com/frimet2000/netfix"
            } }
        } } }
    }
    $json = Join-Path (Resolve-Path $pkgDir).Path "winres.tmp.json"
    [IO.File]::WriteAllText($json, ($spec | ConvertTo-Json -Depth 10))   # UTF-8 without BOM
    Invoke-Native "resources for $orig" { go run $winres make --in $json --out "$pkgDir/rsrc" --arch amd64 } | Out-Null
}

try {
    New-Resources "cmd/netfix" "netfix.exe" "NetFix agent - workgroup file-sharing repair"
    New-Resources "cmd/setup" "NetFixSetup.exe" "NetFix Setup"

    Write-Host "Building dist\netfix.exe ($ver)..." -ForegroundColor Cyan
    Invoke-Native "go build netfix" { go build -trimpath -ldflags $ld -o dist/netfix.exe ./cmd/netfix } | Out-Null
    Invoke-Native "sign" { & $rel sign -version $ver dist/netfix.exe } | Out-Null

    Write-Host "Building dist\NetFixSetup.exe ($ver)..." -ForegroundColor Cyan
    Copy-Item dist/netfix.exe cmd/setup/payload/netfix.exe -Force
    Copy-Item dist/netfix.manifest.json cmd/setup/payload/netfix.manifest.json -Force
    Invoke-Native "go build setup" { go build -trimpath -ldflags "$ld -H windowsgui" -o dist/NetFixSetup.exe ./cmd/setup } | Out-Null
} finally {
    Remove-Item cmd/setup/payload/netfix.exe, cmd/setup/payload/netfix.manifest.json -Force -ErrorAction SilentlyContinue
    Remove-Item cmd/netfix/rsrc_windows_amd64.syso, cmd/setup/rsrc_windows_amd64.syso, cmd/netfix/winres.tmp.json, cmd/setup/winres.tmp.json -Force -ErrorAction SilentlyContinue
}

# Scan every build with Microsoft Defender (no removal) so a flagged build is
# never shipped by accident. Defender's "!ml" verdicts are heuristic and can
# change with any byte of the file.
function Test-Defender([string]$file) {
    $mp = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
    if (-not (Test-Path $mp)) { return "skipped (Defender not available)" }
    if (-not (Test-Path $file)) { return "FLAGGED (file was removed by antivirus)" }
    $out = & $mp -Scan -ScanType 3 -File (Resolve-Path $file).Path -DisableRemediation 2>&1 | Out-String
    if ($out -match "found no threats") { return "clean" }
    if ($out -match "Threat\s+:\s+(\S+)") { return "FLAGGED: " + $matches[1] }
    return "unknown (scan output: " + ($out.Trim() -split "`n" | Select-Object -Last 1) + ")"
}
Write-Host "Scanning with Microsoft Defender..." -ForegroundColor Cyan
$scanAgent = Test-Defender "dist/netfix.exe"
$scanSetup = Test-Defender "dist/NetFixSetup.exe"
foreach ($r in @(@("netfix.exe", $scanAgent), @("NetFixSetup.exe", $scanSetup))) {
    $color = if ($r[1] -eq "clean") { "Green" } elseif ($r[1] -like "FLAGGED*") { "Red" } else { "Yellow" }
    Write-Host ("  {0,-16} {1}" -f $r[0], $r[1]) -ForegroundColor $color
}
if ($scanSetup -like "FLAGGED*") {
    Write-Host "WARNING: Defender flags NetFixSetup.exe - do not distribute this build. Report it as a false positive (https://www.microsoft.com/wdsi/filesubmission) or sign the build." -ForegroundColor Red
}
$agentFlagged = $scanAgent -like "FLAGGED*"
if ($agentFlagged) {
    Write-Host "WARNING: Defender flags netfix.exe - NOT handing it to installed computers (it would be quarantined there)." -ForegroundColor Red
}

# Hand the build to the NetFix installed on this computer (if any). It checks
# the signature itself, installs, restarts, and its peers follow.
try {
    if ($agentFlagged) { throw "agent flagged by Defender" }
    $st = Invoke-RestMethod http://127.0.0.1:47656/api/state -TimeoutSec 3
    if ([version]$st.version -lt [version]$ver) {
        $body = @{ path = (Resolve-Path dist/netfix.exe).Path } | ConvertTo-Json
        Invoke-RestMethod -Method Post http://127.0.0.1:47656/api/update/stage -Body $body -ContentType "application/json" -TimeoutSec 60 | Out-Null
        Write-Host "Local NetFix $($st.version) -> ${ver}: installed; other computers will update from it." -ForegroundColor Green
    } else {
        Write-Host "Local NetFix already at $($st.version)." -ForegroundColor DarkGray
    }
} catch {
    if ($agentFlagged) { Write-Host "Skipped handing the build to installed computers." -ForegroundColor Red } else {
    Write-Host "No NetFix agent on this computer to update (install dist\NetFixSetup.exe on one computer; the rest follow)." -ForegroundColor DarkGray }
}

Write-Host "Package contents:" -ForegroundColor Green
Get-ChildItem dist | Select-Object Name, Length | Format-Table -AutoSize | Out-Host
Write-Host "Install (double-click):      dist\NetFixSetup.exe" -ForegroundColor Yellow
Write-Host "Silent (elevated / RMM):     dist\NetFixSetup.exe /silent /KEY=<shared-secret>" -ForegroundColor Yellow
Write-Host "Uninstall:                   dist\NetFixSetup.exe /uninstall [/silent]" -ForegroundColor Yellow
exit 0
