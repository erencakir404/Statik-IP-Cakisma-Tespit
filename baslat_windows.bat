@echo off
chcp 65001 >nul
title IP Cakisma Onleyici
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
    echo Python bulunamadi. Kurmak icin su komutu calistirin ve bu dosyayi tekrar acin:
    echo     winget install Python.Python.3.12
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Ilk kurulum yapiliyor, bir kac dakika surebilir...
    py -3 -m venv .venv || goto hata
    ".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
    ".venv\Scripts\python.exe" -m pip install -e . || goto hata
)

".venv\Scripts\python.exe" -m ipco.baslat
exit /b 0

:hata
echo Kurulum basarisiz oldu. Yukaridaki hata mesajini kontrol edin.
pause
exit /b 1
