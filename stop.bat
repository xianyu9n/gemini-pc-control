@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

powershell -NoProfile -Command "$p = Get-Process -Name pythonw,GeminiPCControl -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'Gemini PC Control' } | Select-Object -First 1; if (-not $p) { Write-Output '未发现运行中的 Gemini PC Control 窗口。'; exit 1 }; $null = $p.CloseMainWindow(); Write-Output '已请求关闭窗口，等待隧道与端口退出...'; for ($i=0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; if ($p.HasExited) { Write-Output '已干净退出（隧道已停、端口已释放）。'; exit 0 } }; Write-Output '窗口仍未退出，请手动关闭或结束 pythonw 进程。'; exit 1"

if errorlevel 1 (
  echo 关闭失败或没有实例在运行。
  ping -n 3 127.0.0.1 >nul
)
exit /b 0
