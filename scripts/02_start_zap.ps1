$ErrorActionPreference = "Stop"

$BaseDir = Split-Path -Parent $PSScriptRoot
$ZapRoot = Join-Path $BaseDir "zap"
$JdkHome = "E:\Etools\Temurin\jdk-21.0.12.1+1"

if (-not (Test-Path $JdkHome)) {
    Write-Error "JDK 21 not found at: $JdkHome"
    exit 1
}

$env:JAVA_HOME = $JdkHome
$env:PATH = "$JdkHome\bin;$env:PATH"

$zapBat = Get-ChildItem -Path $ZapRoot -Filter "zap.bat" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $zapBat) {
    Write-Error "zap.bat not found under $ZapRoot. Please download ZAP_2.17.1_Crossplatform.zip and run 01_verify_and_extract.ps1 first."
    exit 1
}

Write-Host "Starting OWASP ZAP using JDK: $env:JAVA_HOME" -ForegroundColor Cyan
Write-Host "Launcher: $($zapBat.FullName)" -ForegroundColor Green

Start-Process -FilePath $zapBat.FullName -WorkingDirectory $zapBat.DirectoryName
