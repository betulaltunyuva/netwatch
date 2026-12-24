@echo off
rem NetWatch'u cift tiklayarak baslatir; ayrintilar start.ps1 icinde.
rem PowerShell betik izni yalnizca bu calistirma icin acilir.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
if errorlevel 1 pause
