FROM python:3.14-slim

# Системные зависимости для Tkinter, виртуального дисплея и Keyring
RUN apt-get update && apt-get install -y --no-install-recommends \
    tk \
    xvfb \
    libsecret-1-0 \
    dbus \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Устанавливаем зависимости Python сначала (кэшируемый слой)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Копируем исходный код приложения
COPY . .

# Создаём непривилегированного пользователя
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app && mkdir -p /tmp/.X11-unix && chmod 1777 /tmp/.X11-unix
USER appuser

# Переменные окружения для работы в контейнере
ENV DISPLAY=:99
ENV KRING_BACKEND=file
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Запуск виртуального X11-сервера и приложения
ENTRYPOINT ["sh", "-c", "Xvfb :99 -screen 0 1024x768x16 & sleep 1 && python auth_app.py"]