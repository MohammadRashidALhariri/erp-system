@echo off
chcp 65001 > nul
title نظام ERP - إدارة الأصول
echo.
echo  ================================================
echo   تشغيل نظام ERP...
echo  ================================================
echo.

:: Check Python
python --version > nul 2>&1
if errorlevel 1 (
    echo  ❌ Python غير مثبت!
    echo  حمّل Python من: https://python.org/downloads
    echo  ثم أعد تشغيل هذا الملف.
    pause
    exit
)

:: Install Flask if needed
python -c "import flask" > nul 2>&1
if errorlevel 1 (
    echo  تثبيت Flask...
    pip install flask -q
)

:: Run
cd /d "%~dp0"
echo  ✅ النظام يعمل!
echo  افتح المتصفح على: http://localhost:5000
echo  للإيقاف: أغلق هذه النافذة
echo.
start "" "http://localhost:5000"
python app.py
pause
