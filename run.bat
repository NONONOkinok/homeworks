@echo off
cd /d %~dp0

if "%1"=="install" (
    echo Установка зависимостей...
    python -m pip install -r requirements.txt
    goto end
)

if "%1"=="run" (
    echo Запуск приложения...
    python auth_app.py
    goto end
)

if "%1"=="test" (
    echo Запуск всех тестов...
    python -m pytest tests/
    goto end
)

if "%1"=="test-unit" (
    echo Запуск юнит-тестов...
    python -m pytest tests/test_auth_system.py tests/test_secret_store.py tests/test_token_manager.py tests/test_refresh_token.py tests/test_sessions.py tests/test_rotation.py
    goto end
)

if "%1"=="test-integration" (
    echo Запуск интеграционных тестов...
    python -m pytest tests/test_integration.py
    goto end
)

if "%1"=="clean" (
    echo Очистка...
    rmdir /s /q .pytest_cache 2>nul
    rmdir /s /q htmlcov 2>nul
    del /q /f .coverage 2>nul
    for /d %%d in (__pycache__) do rmdir /s /q %%d 2>nul
    del /q /f users.db 2>nul
    del /q /f users_test.db 2>nul
    goto end
)

echo Использование: run.bat [install|run|test|test-unit|test-integration|clean]
:end