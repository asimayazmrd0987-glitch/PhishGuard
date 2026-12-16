@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 goto python
py -3 -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if errorlevel 1 goto python
py -3 main.py gui
goto finish
:python
python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if errorlevel 1 goto missing
python main.py gui
goto finish
:missing
echo Install Python 3.10 or later from python.org and select Add Python to PATH.
pause
exit /b 2
:finish
if errorlevel 1 pause
