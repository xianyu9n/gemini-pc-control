@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\pythonw.exe" goto :novenv

powershell -NoProfile -Command "try{ if((Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 'http://127.0.0.1:18766/api/ping').StatusCode -eq 200){exit 0}else{exit 1} }catch{exit 1}" >nul 2>&1
if not errorlevel 1 goto :already_running

if exist ".runtime\headless.stop" del /f /q ".runtime\headless.stop" >nul 2>&1

echo Starting Gemini PC Control in headless backend mode ...
start "" "%~dp0.venv\Scripts\pythonw.exe" -m src.main_desktop --headless --watch

set /a tries=0
:wait
set /a tries+=1
powershell -NoProfile -Command "try{ if((Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 'http://127.0.0.1:18766/api/ping').StatusCode -eq 200){exit 0}else{exit 1} }catch{exit 1}" >nul 2>&1
if not errorlevel 1 goto :ok
if %tries% lss 20 (
  ping -n 2 127.0.0.1 >nul
  goto :wait
)
goto :slow

:ok
echo.
echo [OK] Started in headless backend mode (no WebView2 window)
echo      Panel: http://127.0.0.1:18766/ui (open in browser if needed)
echo      Hot reload: enabled (saving under src\ triggers blue-green reload)
echo      Run stop.bat to cleanly stop both the server and tunnel.
ping -n 4 127.0.0.1 >nul
exit /b 0

:already_running
echo.
echo [Notice] Gemini PC Control is already running (127.0.0.1:18766 responded).
echo          To switch to headless mode, run stop.bat first and start again.
ping -n 4 127.0.0.1 >nul
exit /b 0

:slow
echo.
echo [Notice] Service did not become ready within 20s. Check logs\desktop.log
ping -n 5 127.0.0.1 >nul
exit /b 0

:novenv
echo [Error] .venv\Scripts\pythonw.exe not found.
echo Follow the README Quick Start to create the virtual environment and install dependencies.
pause
exit /b 1
