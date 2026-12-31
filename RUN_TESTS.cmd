@echo off
setlocal
cd /d "%~dp0"
echo This explicit test creates and deletes dummy files in an isolated temporary test directory.
echo It never scans or cleans actual caches. It unlocks real cleanup only if Windows tests pass.
choice /c YN /m "Run fixture tests now"
if errorlevel 2 goto finish
where py >nul 2>nul
if errorlevel 1 goto fallback
py -3 -B bootstrap.py --tests-only
goto finish
:fallback
python -B bootstrap.py --tests-only
:finish
pause
