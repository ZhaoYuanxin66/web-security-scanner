$ErrorActionPreference = "Stop"

$BaseDir = Split-Path -Parent $PSScriptRoot
$DateTag = Get-Date -Format "yyyyMMdd"
$OutDir = "E:\antigravityWorkgroup"
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$StageRoot = Join-Path $env:TEMP "sec_scanner_pack_$DateTag"
$PackDir = Join-Path $StageRoot "Web安全扫描套件"
$ZipPath = Join-Path $OutDir "Web安全扫描套件_绿色便携版_$DateTag.zip"

Write-Host "=== Preparing Portable Package ===" -ForegroundColor Cyan
if (Test-Path $StageRoot) { Remove-Item $StageRoot -Recurse -Force }
New-Item -ItemType Directory -Path $PackDir -Force | Out-Null

# 1. Copy webui (exclude config.local.json)
$webuiDst = Join-Path $PackDir "webui"
New-Item -ItemType Directory -Path $webuiDst -Force | Out-Null
Get-ChildItem (Join-Path $BaseDir "webui") -File | Where-Object { $_.Name -ne "config.local.json" } | ForEach-Object {
    Copy-Item $_.FullName -Destination $webuiDst -Force
}

# 2. Copy semgrep rules only
$semgrepDst = Join-Path $PackDir "semgrep"
New-Item -ItemType Directory -Path $semgrepDst -Force | Out-Null
if (Test-Path (Join-Path $BaseDir "semgrep\rules.yml")) {
    Copy-Item (Join-Path $BaseDir "semgrep\rules.yml") -Destination $semgrepDst -Force
}

# 3. Copy scripts, docs & launcher
Copy-Item (Join-Path $BaseDir "scripts") -Destination (Join-Path $PackDir "scripts") -Recurse -Force
foreach ($doc in @("启动安全扫描控制台.bat", "README.md", "Web安全扫描系统使用说明与能力清单.md", ".gitignore")) {
    $srcDoc = Join-Path $BaseDir $doc
    if (Test-Path $srcDoc) { Copy-Item $srcDoc -Destination $PackDir -Force }
}

# 4. Copy nuclei (exe + templates)
$nucleiSrc = Join-Path $BaseDir "nuclei"
$nucleiDst = Join-Path $PackDir "nuclei"
if (Test-Path $nucleiSrc) {
    New-Item -ItemType Directory -Path $nucleiDst -Force | Out-Null
    if (Test-Path (Join-Path $nucleiSrc "nuclei.exe")) {
        Copy-Item (Join-Path $nucleiSrc "nuclei.exe") -Destination $nucleiDst -Force
    }
    if (Test-Path (Join-Path $nucleiSrc "templates")) {
        Write-Host "Copying nuclei templates (this may take a few seconds)..."
        Copy-Item (Join-Path $nucleiSrc "templates") -Destination (Join-Path $nucleiDst "templates") -Recurse -Force
    }
}

# 5. Copy xray & rad binaries only (no personal certs or config)
$xrayDst = Join-Path $PackDir "xray"
New-Item -ItemType Directory -Path $xrayDst -Force | Out-Null
if (Test-Path (Join-Path $BaseDir "xray\xray_windows_amd64.exe")) {
    Copy-Item (Join-Path $BaseDir "xray\xray_windows_amd64.exe") -Destination $xrayDst -Force
}

$radDst = Join-Path $PackDir "rad"
New-Item -ItemType Directory -Path $radDst -Force | Out-Null
if (Test-Path (Join-Path $BaseDir "rad\rad_windows_amd64.exe")) {
    Copy-Item (Join-Path $BaseDir "rad\rad_windows_amd64.exe") -Destination $radDst -Force
}

# 6. Create clean empty folders
foreach ($emptyDir in @("reports", "downloads", "zap", "yakit")) {
    New-Item -ItemType Directory -Path (Join-Path $PackDir $emptyDir) -Force | Out-Null
}

Write-Host "Compressing to $ZipPath ..." -ForegroundColor Yellow
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
& tar.exe -a -cf $ZipPath -C $StageRoot "Web安全扫描套件"
if ($LASTEXITCODE -ne 0) { throw "tar.exe compression failed with exit code $LASTEXITCODE" }

Remove-Item $StageRoot -Recurse -Force -ErrorAction SilentlyContinue

$zipItem = Get-Item $ZipPath
Write-Host "[DONE] Portable package created: $($zipItem.FullName) ($([Math]::Round($zipItem.Length / 1MB, 2)) MB)" -ForegroundColor Green
