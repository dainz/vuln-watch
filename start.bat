@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Node.js 18 or newer is required to run VulnWatch.
    echo Please install Node.js LTS from https://nodejs.org/ and try again.
    pause
    exit /b 1
)

for /f "tokens=1 delims=." %%v in ('node -p "process.versions.node"') do set NODE_MAJOR=%%v
if %NODE_MAJOR% LSS 18 (
    echo [ERROR] Detected Node.js v%NODE_MAJOR%. Node.js 18+ is required for built-in fetch support.
    echo Please upgrade Node.js from https://nodejs.org/ and try again.
    pause
    exit /b 1
)

echo.
echo Starting VulnWatch Vulnerability Monitor...
echo Web Dashboard: http://localhost:3456
echo Press Ctrl+C to stop the server.
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul & start http://localhost:3456"
node server.js

if errorlevel 1 (
    echo.
    echo VulnWatch exited with an error.
    pause
)
