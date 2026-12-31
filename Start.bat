@echo off
setlocal
cd /d "%~dp0"
if errorlevel 1 goto fail
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -I -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
  if not errorlevel 1 goto env
)
py -3 -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
if not errorlevel 1 goto py
python -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
if not errorlevel 1 goto python
echo Install 64-bit Python 3.10 or later from https://www.python.org/downloads/windows/
echo Enable "Add Python to PATH" during installation, then run Start.bat again.
goto fail
:env
".venv\Scripts\python.exe" -I -X utf8 bootstrap.py %1
goto done
:py
py -3 -I -X utf8 bootstrap.py %1
goto done
:python
python -I -X utf8 bootstrap.py %1
:done
if errorlevel 1 goto fail
exit /b 0
:fail
echo HostLens could not start. See README.md for help.
pause
exit /b 1
