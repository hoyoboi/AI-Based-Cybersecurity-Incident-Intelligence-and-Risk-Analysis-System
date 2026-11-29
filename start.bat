@echo off
cd /d "%~dp0"
py -3.11 --version >nul 2>&1
if errorlevel 1 (
  py -3 --version >nul 2>&1
  if errorlevel 1 (
    echo Python was not found. Install Python 3.11 or newer and try again.
    pause
    exit /b 1
  )
  set PYTHON_LAUNCHER=py -3
) else (
  set PYTHON_LAUNCHER=py -3.11
)
if not exist .venv (
  %PYTHON_LAUNCHER% -m venv .venv
  if errorlevel 1 (
    echo Could not create the project environment.
    pause
    exit /b 1
  )
)
call .venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m ml.train_model
python -c "from database.db import initialize_database; from utils.config import DB_PATH; initialize_database(DB_PATH)"
python -m streamlit run app.py
