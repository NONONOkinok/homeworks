@echo off
chcp 65001 > nul
cd /d "%~dp0"

if "%1"=="run" (
    echo Запускаем контейнеризованный проект аутентификации...
    docker compose up --build -d auth-api
    echo.
    echo Готово. Приложение доступно на http://localhost:8000
    exit /b 0
)

if "%1"=="stop" (
    echo Останавливаем и удаляем контейнер...
    docker compose down
    exit /b 0
)

if "%1"=="restart" (
    echo Перезапускаем контейнер...
    docker compose down
    docker compose up --build -d auth-api
    echo Готово. Приложение доступно на http://localhost:8000
    exit /b 0
)

if "%1"=="logs" (
    docker compose logs -f auth-api
    exit /b 0
)

if "%1"=="status" (
    docker compose ps
    exit /b 0
)

echo Использование:
echo   run.bat run       - собрать образ и запустить контейнер в фоне
echo   run.bat stop      - остановить и удалить контейнер
echo   run.bat restart   - перезапустить контейнер
echo   run.bat logs      - посмотреть логи в реальном времени
echo   run.bat status    - состояние контейнера
