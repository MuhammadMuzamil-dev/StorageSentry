@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto fallback
py -3 -B bootstrap.py
goto finish
:fallback
where python >nul 2>nul
if errorlevel 1 goto missing
python -B bootstrap.py
goto finish
:missing
echo Python 3.10 or newer is required. Install it from https://www.python.org/downloads/
:finish
echo.
pause
