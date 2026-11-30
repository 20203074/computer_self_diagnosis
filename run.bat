@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title PC 꺼짐 해결사 (ShutDown Doctor)

set "PY_EXE="
for /f "delims=" %%I in ('where python 2^>nul') do (
    if not defined PY_EXE set "PY_EXE=%%I"
)

if not defined PY_EXE (
    for /f "delims=" %%I in ('where py 2^>nul') do (
        if not defined PY_EXE set "PY_EXE=%%I"
    )
)

if not defined PY_EXE (
    echo [오류] Python을 찾을 수 없습니다. Python 3.10 이상을 설치하고 PATH에 등록해 주세요.
    pause
    exit /b 1
)

echo PC 꺼짐 해결사를 일반 권한 보안 모드로 실행합니다...
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
