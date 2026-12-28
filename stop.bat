@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

powershell -NoProfile -Command "$w = Get-Process -Name pythonw,GeminiPCControl -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -eq 'Gemini PC Control' } | Select-Object -First 1; if ($w) { $null = $w.CloseMainWindow(); Write-Output 'Requested desktop window close; waiting for tunnel and ports to exit...'; for ($i=0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; if ($w.HasExited) { Write-Output 'Exited cleanly (tunnel stopped, ports released).'; exit 0 } }; Write-Output 'Window did not exit in time; please close it manually or end the pythonw process.'; exit 1 }; $hl = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'src\.main_desktop' }); if (-not $hl -or $hl.Count -eq 0) { Write-Output 'No running Gemini PC Control instance found (desktop or headless).'; exit 1 }; $rt = Join-Path (Get-Location) '.runtime'; New-Item -ItemType Directory -Force -Path $rt | Out-Null; $stopFile = Join-Path $rt 'headless.stop'; Set-Content -Path $stopFile -Value ([DateTime]::UtcNow.ToString('o')) -Encoding UTF8; Write-Output 'Detected headless instance; sent graceful stop signal and waiting for tunnel and ports to exit...'; for ($i=0; $i -lt 50; $i++) { Start-Sleep -Milliseconds 500; $alive = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'src\.main_desktop' }); if ($alive.Count -eq 0) { Remove-Item -Force -ErrorAction SilentlyContinue $stopFile; Write-Output 'Exited cleanly (tunnel stopped, ports released).'; exit 0 } }; Write-Output 'Headless instance did not exit within 25s; check logs\desktop.log or end the pythonw process manually.'; exit 1"

if errorlevel 1 (
  echo Stop failed or no instance is running.
  ping -n 3 127.0.0.1 >nul
)
exit /b 0
