@echo off
setlocal
cd /d "%~dp0" || exit /b 1
call Start.bat --protection-check
if errorlevel 1 exit /b 1
pause
