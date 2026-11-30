@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title PC 꺼짐 해결사 (ShutDown Doctor - Admin)

set "PY_EXE="
for /f "delims=" %%I in ('where python 2^>nul') do (
    if not defined PY_EXE set "PY_EXE=%%I"
)

if not defined PY_EXE (
    echo [오류] Python을 찾을 수 없습니다. Python 3.10 이상을 설치해 주세요.
    pause
    exit /b 1
)

echo [안내] 기본 실행(run.bat)은 일반 권한을 유지하고 수리 작업 시에만 개별 승격합니다.
echo [안내] 전체 관리자 권한 실행을 요청합니다...

net session >nul 2>&1
if %errorlevel% equ 0 goto :RUN_ADMIN

powershell -NoProfile -Command "Start-Process -FilePath '%PY_EXE%' -ArgumentList '\"%~dp0main.py\"' -WorkingDirectory '%~dp0' -Verb RunAs" 2>nul
if %errorlevel% equ 0 exit /b

echo [안내] 관리자 승격이 취소되어 일반 권한 보안 모드로 실행합니다...
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
exit /b

:RUN_ADMIN
"%PY_EXE%" "%~dp0main.py"
if %errorlevel% neq 0 pause
