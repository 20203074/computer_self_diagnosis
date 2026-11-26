@echo off
setlocal
cd /d "%~dp0"
title PC ���� �ذ�� (ShutDown Doctor)

:: 1. ���̽� ���� ���� Ž��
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
    echo [����] Python�� ã�� �� �����ϴ�. Python 3.11�� ��ġ�Ǿ� �ִ��� Ȯ���� �ּ���.
    pause
    exit /b 1
)

:: 2. ������ ���� Ȯ��
net session >nul 2>&1
if %errorlevel% equ 0 goto :RUN_ADMIN

:: 3. �Ϲ� ����� ����� �� �°� �õ�, ���� �� ��� �Ϲ� ���� ���� (â�� �ٷ� ������ ���� ��õ ����)
echo [�ȳ�] ������ ���� Ȯ�� ��...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%PY_EXE%' -ArgumentList '""%~dp0main.py""' -WorkingDirectory '%~dp0' -Verb RunAs" 2>nul
if %errorlevel% equ 0 exit /b

echo [�ȳ�] �Ϲ� ���� PC ���� �ذ�縦 �����մϴ�...
echo [��] �ý��� ���� ���� ����(SFC/DISM) �ÿ��� ���� ��Ŭ�� �� '������ �������� ����'�� ������ �ּ���.
echo.
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
exit /b

:RUN_ADMIN
echo [������ ����] PC ���� �ذ�� ���α׷��� �����մϴ�...
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
