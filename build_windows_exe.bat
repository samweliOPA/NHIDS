@echo off
setlocal
cd /d "%~dp0"
if not exist venv\Scripts\activate.bat (
  echo Virtual environment not found. Run install_dependencies.bat first.
  pause
  exit /b 1
)
call venv\Scripts\activate.bat
pip install pyinstaller
pyinstaller NHIDS.spec --clean --noconfirm
echo.
echo If build succeeded, your EXE is in: dist\NHIDS\NHIDS.exe
pause
