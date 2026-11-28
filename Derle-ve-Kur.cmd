@echo off
setlocal
cd /d "%~dp0"
echo AGFO Vault - building and installing on this computer...
echo (The first run downloads the build tools; it can take a few minutes.)
echo.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\build_local.ps1" -Install
if errorlevel 1 (
  echo.
  echo Build or install failed. Details: %LOCALAPPDATA%\AGFO\Vault\build\last-build.txt
  pause
  exit /b 1
)
echo.
echo Done. Shortcuts: Start menu ^> AGFO and Desktop "AGFO Vault".
echo Your vault is stored in %APPDATA%\AGFO\Vault
pause
