@echo off
echo ========================================
echo AI Cyber Deception System Startup
echo ========================================
echo.

echo Checking Python installation...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.8+ and add it to PATH
    pause
    exit /b 1
)

echo Checking virtual environment...
if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)

echo Activating virtual environment...
call venv\Scripts\activate.bat

echo Installing dependencies...
python -m pip install -r requirements.txt

echo Initializing database...
python init_db.py --sqlite

echo.
echo ========================================
echo Starting AI Cyber Deception System
echo ========================================
echo.
echo Dashboard will be available at: http://localhost:8000
echo Username: admin
echo Password: admin123
echo.
echo Press Ctrl+C to stop the server
echo.

python app.py
