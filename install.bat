@echo off
title Security Scanner PRO - Installer
chcp 65001 >nul

echo ==============================================================
echo                 SECURITY SCANNER PRO INSTALLER
echo ==============================================================
echo.

echo Starting installation...
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed!
    echo Install Python from https://python.org
    pause
    exit /b 1
)

echo Python found.
echo.

REM Install dependencies
echo Installing required packages...
echo.

pip install ttkbootstrap
if errorlevel 1 (
    echo ERROR installing ttkbootstrap
    pause
    exit /b 1
)

pip install reportlab
if errorlevel 1 (
    echo ERROR installing reportlab
    pause
    exit /b 1
)

pip install matplotlib
if errorlevel 1 (
    echo ERROR installing matplotlib
    pause
    exit /b 1
)

pip install requests
if errorlevel 1 (
    echo ERROR installing requests
    pause
    exit /b 1
)

pip install beautifulsoup4
if errorlevel 1 (
    echo ERROR installing beautifulsoup4
    pause
    exit /b 1
)

echo All dependencies installed successfully.
echo.

REM Create folders
echo Creating folders...
if not exist "scan_results" mkdir scan_results
if not exist "downloaded_files" mkdir downloaded_files
if not exist "logs" mkdir logs
if not exist "exports" mkdir exports

echo Folders created.
echo.

echo ==============================================================
echo INSTALLATION COMPLETED SUCCESSFULLY
echo ==============================================================

set /p start_now="Launch Security Scanner PRO now? (y/n): "
if /i "%start_now%"=="y" (
    python security_scanner_pro.py
)

pause
