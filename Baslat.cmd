@echo off
rem Run from source (development). For installation use Derle-ve-Kur.cmd.
where py >nul 2>nul
if not errorlevel 1 ( start "" pyw -3 "%~dp0app.pyw" & exit /b )
start "" pythonw "%~dp0app.pyw"
