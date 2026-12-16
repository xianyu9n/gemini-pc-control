@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

powershell -NoProfile -Command "$w = Get-Process -Name pythonw,GeminiPCControl -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'Gemini PC Control' } | Select-Object -First 1; if ($w) { $null = $w.CloseMainWindow(); Write-Output '已请求关闭桌面窗口，等待隧道与端口退出...'; for ($i=0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; if ($w.HasExited) { Write-Output '已干净退出（隧道已停、端口已释放）。'; exit 0 } }; Write-Output '窗口仍未退出，请手动关闭或结束 pythonw 进程。'; exit 1 }; $hl = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'src\.main_desktop' }); if (-not $hl -or $hl.Count -eq 0) { Write-Output '未发现运行中的 Gemini PC Control 实例（桌面或无头模式）。'; exit 1 }; $rt = Join-Path (Get-Location) '.runtime'; New-Item -ItemType Directory -Force -Path $rt | Out-Null; $stopFile = Join-Path $rt 'headless.stop'; Set-Content -Path $stopFile -Value ([DateTime]::UtcNow.ToString('o')) -Encoding UTF8; Write-Output '检测到无头模式实例，已发送优雅停止信号，等待隧道与端口退出...'; for ($i=0; $i -lt 50; $i++) { Start-Sleep -Milliseconds 500; $alive = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'src\.main_desktop' }); if ($alive.Count -eq 0) { Remove-Item -Force -ErrorAction SilentlyContinue $stopFile; Write-Output '已干净退出（隧道已停、端口已释放）。'; exit 0 } }; Write-Output '无头实例在 25 秒内未完全退出，请查看 logs\desktop.log 或手动结束 pythonw 进程。'; exit 1"

if errorlevel 1 (
  echo 关闭失败或没有实例在运行。
  ping -n 3 127.0.0.1 >nul
)
exit /b 0
