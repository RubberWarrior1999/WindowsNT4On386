@echo off
setlocal
cd /d "%~dp0"
python -B -X utf8 build_iso.py --gui
if errorlevel 1 pause
