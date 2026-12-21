"""Точка входа бэкенд-API (FastAPI). Запускается внутри Docker-контейнера."""

import sys
import os
from pathlib import Path

# Добавляем backend/app/ в sys.path — для плоских импортов
# (from refresh_token import ...) внутри скопированных модулей.
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

# Добавляем backend/ в sys.path — для импорта пакета app из uvicorn.
_BACKEND_DIR = os.path.dirname(_APP_DIR)
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from app.api import routes

app = FastAPI(
    title="Auth Backend API",
    version="1.0.0",
    description="Бэкенд системы аутентификации с управлением сессиями и JWT-токенами.",
)

app.include_router(routes.router, prefix="/api")

# Статические файлы (CSS, JS, изображения)
app.mount("/static", StaticFiles(directory="app/static"), name="static")


def _render_html(filename: str) -> HTMLResponse:
    """Простая загрузка HTML-файла без шаблонизатора."""
    template_path = Path(__file__).parent / "templates" / filename
    html = template_path.read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@app.get("/", response_class=HTMLResponse)
async def web_login(request: Request):
    """Главная страница — форма входа."""
    return _render_html("login.html")


@app.get("/register", response_class=HTMLResponse)
async def web_register(request: Request):
    """Страница регистрации."""
    return _render_html("register.html")


@app.get("/sessions", response_class=HTMLResponse)
async def web_sessions(request: Request):
    """Страница управления сессиями."""
    return _render_html("sessions.html")


@app.get("/files", response_class=HTMLResponse)
async def web_files(request: Request):
    """Страница файловое хранилище."""
    return _render_html("files.html")