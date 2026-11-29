@echo off
rem Windows: double-click to build, install and open ircollect (needs Git for Windows).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
echo.
pause
