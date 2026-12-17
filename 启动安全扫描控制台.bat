@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "NODE_BIN="
where node >nul 2>nul
if %errorlevel%==0 (
  for /f "delims=" %%i in ('where node') do (
    set "NODE_BIN=%%i"
    goto :found_node
  )
)
if exist "D:\tools\node\node.exe" set "NODE_BIN=D:\tools\node\node.exe"

:found_node
if "%NODE_BIN%"=="" (
  echo [Error] Node.js not found! Please install Node.js 18+ from https://nodejs.org/ and try again.
  pause
  exit /b 1
)

echo Using Node: %NODE_BIN%
echo Starting Web Security Scanner Console at http://127.0.0.1:18888 ...
start "" cmd /c "timeout /t 1 /nobreak >nul && start http://127.0.0.1:18888"
"%NODE_BIN%" "webui\server.mjs"
pause
