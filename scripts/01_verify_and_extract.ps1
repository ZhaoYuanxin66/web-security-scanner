$ErrorActionPreference = "Stop"

$BaseDir = Split-Path -Parent $PSScriptRoot
$DownloadDir = Join-Path $BaseDir "downloads"

$Packages = @(
    @{
        Name = "OWASP ZAP v2.17.1"
        File = "ZAP_2.17.1_Crossplatform.zip"
        ExpectedBytes = 304366443
        ExtractTo = (Join-Path $BaseDir "zap")
        Type = "zip"
    },
    @{
        Name = "Chaitin xray v1.9.11"
        File = "xray_windows_amd64.exe.zip"
        ExpectedBytes = 29222824
        ExtractTo = (Join-Path $BaseDir "xray")
        Type = "zip"
    },
    @{
        Name = "Chaitin rad v1.0"
        File = "rad_windows_amd64.zip"
        ExpectedBytes = 8168667
        ExtractTo = (Join-Path $BaseDir "rad")
        Type = "zip"
    },
    @{
        Name = "Nuclei v3.11.1"
        File = "nuclei_3.11.1_windows_amd64.zip"
        ExpectedBytes = 46067128
        ExtractTo = (Join-Path $BaseDir "nuclei")
        Type = "zip"
    },
    @{
        Name = "Yakit v1.4.9-1212"
        File = "Yakit-1.4.9-1212-windows-amd64.exe"
        ExpectedBytes = 194855264
        ExtractTo = (Join-Path $BaseDir "yakit")
        Type = "exe"
    }
)

Write-Host "=== Security Scanner Package Verification & Extraction ===" -ForegroundColor Cyan
Write-Host "Download directory: $DownloadDir`n"

foreach ($pkg in $Packages) {
    $filePath = Join-Path $DownloadDir $pkg.File
    Write-Host "[$($pkg.Name)] $($pkg.File)" -ForegroundColor Yellow

    if (-not (Test-Path $filePath)) {
        Write-Host "  [MISSING] File not found in downloads folder." -ForegroundColor Red
        continue
    }

    $actualBytes = (Get-Item $filePath).Length
    $hash = (Get-FileHash -Path $filePath -Algorithm SHA256).Hash
    Write-Host "  Size   : $actualBytes bytes (Expected: $($pkg.ExpectedBytes) bytes)"
    Write-Host "  SHA256 : $hash"

    if ($actualBytes -ne $pkg.ExpectedBytes) {
        Write-Host "  [FAIL] Size mismatch! Please re-download this file." -ForegroundColor Red
        continue
    }

    Write-Host "  [OK] Size verified." -ForegroundColor Green

    if ($pkg.Type -eq "zip") {
        if (-not (Test-Path $pkg.ExtractTo)) {
            New-Item -ItemType Directory -Path $pkg.ExtractTo -Force | Out-Null
        }
        Write-Host "  Extracting to $($pkg.ExtractTo) ..."
        Expand-Archive -Path $filePath -DestinationPath $pkg.ExtractTo -Force
        Write-Host "  [DONE] Extracted successfully." -ForegroundColor Green
    } else {
        Write-Host "  [ACTION] Please double-click '$filePath' and install it to: $($pkg.ExtractTo)" -ForegroundColor Cyan
    }
}

Write-Host "`nAll checks finished." -ForegroundColor Cyan
