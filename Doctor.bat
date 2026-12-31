@echo off
setlocal
cd /d "%~dp0"
call Start.bat --doctor
if errorlevel 1 exit /b 1
pause
