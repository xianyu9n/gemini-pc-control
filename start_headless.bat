@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\pythonw.exe" goto :novenv

powershell -NoProfile -Command "try{ if((Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 'http://127.0.0.1:18766/api/ping').StatusCode -eq 200){exit 0}else{exit 1} }catch{exit 1}" >nul 2>&1
if not errorlevel 1 goto :already_running

if exist ".runtime\headless.stop" del /f /q ".runtime\headless.stop" >nul 2>&1

echo 正在以无头后端模式启动 Gemini PC Control ...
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
echo [OK] 已以无头后端模式启动（无 WebView2 窗口）
echo      面板 http://127.0.0.1:18766/ui（需要时用浏览器打开）
echo      自动热重载：已开启（保存 src\ 下代码后自动蓝绿切流）
echo      运行 stop.bat 可干净停止服务与公网隧道。
ping -n 4 127.0.0.1 >nul
exit /b 0

:already_running
echo.
echo [提示] 检测到 Gemini PC Control 已在运行（127.0.0.1:18766 响应正常）。
echo        如需切换为无头模式，请先运行 stop.bat 再启动。
ping -n 4 127.0.0.1 >nul
exit /b 0

:slow
echo.
echo [提示] 服务 20 秒内未就绪，请查看 logs\desktop.log
ping -n 5 127.0.0.1 >nul
exit /b 0

:novenv
echo [错误] 找不到 .venv\Scripts\pythonw.exe
echo 请先按 README 的「快速开始」创建虚拟环境并安装依赖。
pause
exit /b 1
