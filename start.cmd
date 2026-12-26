@echo off
rem Starts all of NetScope: backend, database and dashboard.
rem Double-click it, or run it with options, for example: start.cmd --demo
setlocal
cd /d "%~dp0"
if exist ".tools\uv\uv.exe" (
    rem A project-local toolchain, kept entirely inside this folder.
    set "PATH=%~dp0.tools\uv;%PATH%"
    set "UV_CACHE_DIR=%~dp0.tools\uv-cache"
    set "UV_PYTHON_INSTALL_DIR=%~dp0.tools\python"
    set "UV_PYTHON_PREFERENCE=only-managed"
)
where uv >nul 2>nul
if errorlevel 1 (
    echo NetScope needs uv, a small Python installer. Get it from:
    echo   https://docs.astral.sh/uv/getting-started/installation/
    pause
    exit /b 1
)
uv run --no-dev netscope %*
if errorlevel 1 pause
