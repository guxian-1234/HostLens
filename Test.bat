@echo off
setlocal
cd /d "%~dp0" || exit /b 1
call Start.bat --check
if errorlevel 1 exit /b 1
echo See the TestResults folder for your local report.
pause
