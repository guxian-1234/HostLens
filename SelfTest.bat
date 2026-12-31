@echo off
setlocal
cd /d "%~dp0"
call Start.bat --test
if errorlevel 1 exit /b 1
echo All HostLens Python tests passed.
pause
