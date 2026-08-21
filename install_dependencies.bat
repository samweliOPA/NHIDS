@echo off
setlocal
cd /d "%~dp0"
echo =====================================================
echo NHIDS - Dependency Installer
echo =====================================================
where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.11 or 3.12 and tick Add Python to PATH.
  pause
  exit /b 1
)
if not exist venv (
  echo Creating virtual environment...
  python -m venv venv
)
call venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check the error above.
  pause
  exit /b 1
)
echo.
echo Dependencies installed successfully.
echo Install Npcap separately for live capture, then run run_nhids.bat as Administrator.
pause
