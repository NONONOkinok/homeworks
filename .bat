@echo off
cd /d %~dp0

if "%1"=="install" (
    python -m pip install -r requirements.txt
    goto end
)

if "%1"=="run" (
    python auth_app.py
    goto end
)

if "%1"=="test" (
    python -m pytest
    goto end
)

if "%1"=="clean" (
    rmdir /s /q .pytest_cache 2>nul
    rmdir /s /q htmlcov 2>nul
    del /q /f .coverage 2>nul
    for /d %%d in (__pycache__) do rmdir /s /q %%d 2>nul
    del /q /f users.db 2>nul
    del /q /f users_test.db 2>nul
    goto end
)

echo Использование: run.bat [install|run|test|clean]
:end
