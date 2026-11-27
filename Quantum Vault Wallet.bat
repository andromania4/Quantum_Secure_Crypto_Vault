@echo off
rem Double-click to open the Quantum Vault desktop wallet.
cd /d "%~dp0"
if not exist ".venv\Scripts\pythonw.exe" (
  echo The Python environment is missing. In this folder, run:
  echo   python -m venv .venv
  echo   .venv\Scripts\python -m pip install -r requirements.txt
  pause
  exit /b 1
)
start "" ".venv\Scripts\pythonw.exe" -m qvault gui %*
