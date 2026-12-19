@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\policy.ps1" compare examples/before.json examples/after.json
set "task_exit=%ERRORLEVEL%"
pause
exit /b %task_exit%
