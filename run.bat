@echo off
setlocal
cd /d "%~dp0"
title PC ���� �ذ�� (ShutDown Doctor)

set "PY_EXE=C:\Users\yt\AppData\Local\Programs\Python\Python311\python.exe"
if not exist "%PY_EXE%" (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else (
        for /f "delims=" %%I in ('where python 2^>nul') do (
            if not defined PY_EXE set "PY_EXE=%%I"
        )
    )
)

if not defined PY_EXE (
    echo [����] Python�� ã�� �� �����ϴ�.
    pause
    exit /b 1
)

echo PC ���� �ذ�縦 �����մϴ�...
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
