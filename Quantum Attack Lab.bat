@echo off
rem Double-click to run the Phase III quantum attack lab and save its results.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo The Python environment is missing. In this folder, run:
  echo   python -m venv .venv
  echo   .venv\Scripts\python -m pip install -r requirements-attack.txt
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m qvault attack --save results %*
echo.
pause
