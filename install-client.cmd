@echo off
rem Installs or updates the Message Router client for the logged-on user (no administrator rights needed).
rem Settings: install-client.json next to this file. Uninstall: install-client.cmd -Uninstall
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-client.ps1" %*
exit /b %ERRORLEVEL%
