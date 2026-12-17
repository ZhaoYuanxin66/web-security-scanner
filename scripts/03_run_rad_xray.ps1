param(
    [Parameter(Mandatory = $true)]
    [string]$TargetUrl,

    [string]$Cookie = "",

    [string]$BrowserPath = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",

    [int]$ProxyPort = 7777
)

$ErrorActionPreference = "Stop"

$BaseDir = Split-Path -Parent $PSScriptRoot
$XrayDir = Join-Path $BaseDir "xray"
$RadDir = Join-Path $BaseDir "rad"
$ReportDir = Join-Path $BaseDir "reports"

if (-not (Test-Path $ReportDir)) {
    New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
}

$xrayExe = Get-ChildItem -Path $XrayDir -Filter "xray*.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
$radExe = Get-ChildItem -Path $RadDir -Filter "rad*.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1

if (-not $xrayExe) {
    Write-Error "xray executable not found under $XrayDir. Please run 01_verify_and_extract.ps1 first."
    exit 1
}
if (-not $radExe) {
    Write-Error "rad executable not found under $RadDir. Please run 01_verify_and_extract.ps1 first."
    exit 1
}
if (-not (Test-Path $BrowserPath)) {
    Write-Error "Browser executable not found at: $BrowserPath. Please pass -BrowserPath explicitly."
    exit 1
}

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportPath = Join-Path $ReportDir "xray_$timestamp.html"
$listenAddr = "127.0.0.1:$ProxyPort"

Write-Host "=== Starting rad + xray Linked Scan ===" -ForegroundColor Cyan
Write-Host "Target URL : $TargetUrl"
Write-Host "Browser    : $BrowserPath"
Write-Host "Proxy      : $listenAddr"
Write-Host "Report     : $reportPath`n"

$xrayArgs = @("webscan", "--listen", $listenAddr, "--html-output", $reportPath)
$xrayProc = Start-Process -FilePath $xrayExe.FullName -ArgumentList $xrayArgs -WorkingDirectory $xrayExe.DirectoryName -PassThru

Start-Sleep -Seconds 3

try {
    $radArgs = @("-t", $TargetUrl, "-http-proxy", $listenAddr, "-browser-path", $BrowserPath)
    if ($Cookie -ne "") {
        $radArgs += @("-cookie", $Cookie)
    }

    Write-Host "Running rad crawler..." -ForegroundColor Yellow
    & $radExe.FullName @radArgs
    Write-Host "`nrad crawling finished. Waiting 5 seconds for xray to flush remaining passive checks..." -ForegroundColor Yellow
    Start-Sleep -Seconds 5
}
finally {
    if ($xrayProc -and -not $xrayProc.HasExited) {
        Write-Host "Stopping xray (PID: $($xrayProc.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $xrayProc.Id -Force -ErrorAction SilentlyContinue
    }
}

if (Test-Path $reportPath) {
    Write-Host "`n[DONE] Scan report generated: $reportPath" -ForegroundColor Green
} else {
    Write-Host "`n[INFO] No vulnerabilities reported or xray exited before generating HTML report." -ForegroundColor Gray
}
