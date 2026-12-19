@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\moon.ps1" run cmd/demo
set "task_exit=%ERRORLEVEL%"
pause
exit /b %task_exit%
