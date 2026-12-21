"""Маршруты бэкенд-API: регистрация, вход, управление сессиями, ротация токенов."""

from __future__ import annotations

import sqlite3
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from app.database import get_db_connection, init_db
from app.secret_store import KeyringSecretStore, SecretStoreError, load_or_create_signing_key
from app.session_manager import (
    open_session,
    authorize,
    list_sessions,
    refresh_session_token,
    revoke_session,
    revoke_all_sessions,
    restore_session,
    SessionError,
    acquire_lease,
    release_lease,
)
from app.refresh_token import RefreshTokenError, rotate_refresh_token
from app.token_manager import AccessTokenError
from app.proof_manager import ProofError, create_proof, load_private_key
from app.models import (
    RegisterRequest, RegisterResponse,
    LoginRequest, LoginResponse,
    SessionsListResponse, SessionInfo,
    RefreshResponse, RevokeResponse,
    RestoreRequest, RestoreResponse,
    ErrorResponse,
)

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")

# Кэш секрета подписи (загружается один раз при старте)
_signing_key: bytes | None = None


def _get_signing_key() -> bytes:
    global _signing_key
    if _signing_key is None:
        store = KeyringSecretStore()
        _signing_key = load_or_create_signing_key(store)
    return _signing_key


def _get_store() -> KeyringSecretStore:
    return KeyringSecretStore()


def _get_conn() -> sqlite3.Connection:
    return get_db_connection()


def _handle_session_error(exc: SessionError) -> HTTPException:
    detail_map = {
        "no_user": "Пользователь не найден",
        "disabled": "Пользователь отключён",
        "no_session": "Сессия не найдена или отозвана",
        "revoked": "Сессия отозвана",
        "expired": "Сессия истекла",
        "proof_missing": "Proof Key отсутствует",
        "proof_storage": "Ошибка хранилища Proof Key",
        "storage": "Ошибка хранилища",
        "lease_held_by_another": "Сессия используется другим экземпляром",
        "no_token": "Refresh Token не найден",
        "token_expired": "Refresh Token истек",
        "keyring_unavailable": "Keyring недоступен",
        "token_missing_from_store": "Refresh Token отсутствует в хранилище",
        "proof_key_missing": "Закрытый ключ Proof Key отсутствует",
    }
    return HTTPException(status_code=400, detail=detail_map.get(exc.code, str(exc)))


@router.on_event("startup")
def _startup() -> None:
    """Инициализация БД и секрета подписи при запуске контейнера."""
    init_db()
    _get_signing_key()




@router.post("/auth/register", response_model=RegisterResponse)
def api_register(req: RegisterRequest):
    """Регистрация пользователя с автоматическим созданием первой сессии."""
    from app import auth_system as backend_auth_system

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    try:
        success, message = backend_auth_system.register_user(
            req.username, req.password, req.confirm
        )
        if not success:
            raise HTTPException(status_code=400, detail=message)

        result = open_session(conn, store, signing_key, req.username)

        return RegisterResponse(
            user_id=result["user_id"],
            session_id=result["session_id"],
            access_token=result["access_token"],
            refresh_token=result["refresh_token"],
            access_expires_at=result["access_expires_at"],
            refresh_expires_at=result["refresh_expires_at"],
        )
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/auth/login", response_model=LoginResponse)
def api_login(req: LoginRequest):
    """Вход пользователя с созданием новой сессии."""
    from app import auth_system as backend_auth_system

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    ok, message = backend_auth_system.login_user(req.username, req.password)
    if not ok:
        raise HTTPException(status_code=401, detail=message)

    try:
        result = open_session(conn, store, signing_key, req.username)

        return LoginResponse(
            user_id=result["user_id"],
            session_id=result["session_id"],
            access_token=result["access_token"],
            refresh_token=result["refresh_token"],
            access_expires_at=result["access_expires_at"],
            refresh_expires_at=result["refresh_expires_at"],
        )
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/sessions", response_model=LoginResponse)
def api_create_session(username: str, password: str):
    """Создать дополнительную сессию (с подтверждением пароля)."""
    from app import auth_system as backend_auth_system

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    ok, message = backend_auth_system.login_user(username, password)
    if not ok:
        raise HTTPException(status_code=401, detail=message)

    try:
        result = open_session(conn, store, signing_key, username)

        return LoginResponse(
            user_id=result["user_id"],
            session_id=result["session_id"],
            access_token=result["access_token"],
            refresh_token=result["refresh_token"],
            access_expires_at=result["access_expires_at"],
            refresh_expires_at=result["refresh_expires_at"],
        )
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.get("/sessions", response_model=SessionsListResponse)
def api_list_sessions(username: str):
    """Получить список активных сессий пользователя."""
    conn = _get_conn()
    try:
        sessions = list_sessions(conn, username)
        return SessionsListResponse(
            sessions=[
                SessionInfo(
                    session_id=s["session_id"],
                    created_at=s["created_at"],
                    last_activity_at=s.get("last_activity_at"),
                    expires_at=s["expires_at"],
                    absolute_expires_at=s.get("absolute_expires_at"),
                    state=s["state"],
                )
                for s in sessions
            ]
        )
    finally:
        conn.close()


@router.post("/sessions/{session_id}/refresh", response_model=RefreshResponse)
def api_refresh_tokens(session_id: str, username: str, refresh_token: str):
    """Ротация пары токенов внутри сессии."""
    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    try:
        private_key = load_private_key(store, session_id)
        proof = create_proof(private_key, session_id, "refresh_rotation")

        result = rotate_refresh_token(
            conn, store, signing_key, refresh_token, proof
        )

        return RefreshResponse(
            session_id=result["session_id"],
            user_id=result["user_id"],
            access_token=result["access_token"],
            refresh_token=result["refresh_token"],
            access_expires_at=result["access_expires_at"],
            refresh_expires_at=result["refresh_expires_at"],
            token_id=result["token_id"],
        )
    except SessionError as exc:
        raise _handle_session_error(exc)
    except RefreshTokenError as exc:
        detail_map = {
            "unknown": "Токен не найден",
            "not_current": "Токен не является действующим",
            "expired": "Токен истек",
            "replay": "Обнаружено повторное использование токена",
            "no_session": "Сессия не найдена или отозвана",
            "disabled": "Пользователь отключён",
            "invalid_proof": "Неверное доказательство владения",
            "storage": "Ошибка хранилища",
        }
        raise HTTPException(status_code=400, detail=detail_map.get(exc.code, "Ошибка ротации"))
    except ProofError:
        raise HTTPException(status_code=400, detail="Неверное доказательство владения")
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/sessions/{session_id}/revoke", response_model=RevokeResponse)
def api_revoke_session(session_id: str, reason: str = "api_revoke"):
    """Отозвать конкретную сессию."""
    conn = _get_conn()
    store = _get_store()

    try:
        revoke_session(conn, store, session_id, reason)
        return RevokeResponse(ok=True)
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/sessions/revoke-all", response_model=RevokeResponse)
def api_revoke_all_sessions(username: str):
    """Отозвать все сессии пользователя."""
    conn = _get_conn()
    store = _get_store()

    try:
        revoke_all_sessions(conn, store, username)
        return RevokeResponse(ok=True)
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/sessions/restore", response_model=RestoreResponse)
def api_restore_session(req: RestoreRequest):
    """Восстановить сессию после перезапуска (единый механизм ротации внутри сессии)."""
    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    try:
        result = restore_session(conn, store, signing_key, req.session_id)

        return RestoreResponse(
            session_id=result["session_id"],
            user_id=result["user_id"],
            access_token=result["access_token"],
            refresh_token=result["refresh_token"],
            access_expires_at=result["access_expires_at"],
            refresh_expires_at=result["refresh_expires_at"],
            token_id=result["token_id"],
        )
    except SessionError as exc:
        raise _handle_session_error(exc)
    except SecretStoreError:
        raise HTTPException(status_code=500, detail="Хранилище секретов недоступно")
    finally:
        conn.close()


@router.post("/web/auth/logout")
async def web_logout(request: Request):
    """Выход из сессии — отзывает текущую сессию и чистит куки."""
    form = await request.form()
    session_id = form.get("session_id", "")
    username = form.get("username", "")

    conn = _get_conn()
    store = _get_store()

    try:
        if session_id:
            revoke_session(conn, store, session_id, "user_logout")
    except SessionError:
        pass
    except SecretStoreError:
        pass
    finally:
        conn.close()

    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(key="session_id")
    response.delete_cookie(key="username")
    return response


@router.post("/web/sessions/{session_id}/refresh")
async def web_refresh_session(request: Request, session_id: str):
    """Веб-форма ротации токенов сессии."""
    form = await request.form()
    username = form.get("username", "")
    refresh_token = form.get("refresh_token", "")

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    try:
        private_key = load_private_key(store, session_id)
        proof = create_proof(private_key, session_id, "refresh_rotation")

        result = rotate_refresh_token(
            conn, store, signing_key, refresh_token, proof
        )

        response = RedirectResponse(url="/sessions", status_code=303)
        response.set_cookie(key="session_id", value=result["session_id"])
        response.set_cookie(key="username", value=username)
        return response
    except (SessionError, RefreshTokenError, ProofError) as exc:
        return templates.TemplateResponse("sessions.html", {
            "request": request,
            "error": str(exc),
            "username": username,
        })
    except SecretStoreError:
        return templates.TemplateResponse("sessions.html", {
            "request": request,
            "error": "Хранилище секретов недоступно",
            "username": username,
        })
    finally:
        conn.close()


@router.post("/web/sessions/{session_id}/revoke")
async def web_revoke_session(request: Request, session_id: str):
    """Веб-форма отзыва сессии."""
    form = await request.form()
    username = form.get("username", "")

    conn = _get_conn()
    store = _get_store()

    try:
        revoke_session(conn, store, session_id, "user_revoke")
    except SessionError:
        pass
    except SecretStoreError:
        pass
    finally:
        conn.close()

    response = RedirectResponse(url="/sessions", status_code=303)
    response.delete_cookie(key="session_id")
    response.delete_cookie(key="username")
    return response


@router.post("/web/sessions/revoke-all")
async def web_revoke_all_sessions(request: Request):
    """Веб-форма отзыва всех сессий пользователя."""
    form = await request.form()
    username = form.get("username", "")

    conn = _get_conn()
    store = _get_store()

    try:
        revoke_all_sessions(conn, store, username)
    except SessionError:
        pass
    except SecretStoreError:
        pass
    finally:
        conn.close()

    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(key="session_id")
    response.delete_cookie(key="username")
    return response


@router.post("/web/sessions/restore")
async def web_restore_session(request: Request):
    """Веб-форма восстановления сессии после перезапуска."""
    form = await request.form()
    session_id = form.get("session_id", "")

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    try:
        result = restore_session(conn, store, signing_key, session_id)

        response = RedirectResponse(url="/sessions", status_code=303)
        response.set_cookie(key="session_id", value=result["session_id"])
        response.set_cookie(key="username", value=result.get("user_id", ""))
        return response
    except SessionError as exc:
        return templates.TemplateResponse("sessions.html", {
            "request": request,
            "error": str(exc),
        })
    except SecretStoreError:
        return templates.TemplateResponse("sessions.html", {
            "request": request,
            "error": "Хранилище секретов недоступно",
        })
    finally:
        conn.close()


@router.post("/web/auth/login")
async def web_login(request: Request):
    """Web form login — принимает форму и редиректит на страницу сессий."""
    form = await request.form()
    username = form.get("username", "")
    password = form.get("password", "")

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    from app import auth_system as backend_auth_system
    ok, message = backend_auth_system.login_user(username, password)
    if not ok:
        return templates.TemplateResponse("login.html", {"request": request, "error": message})

    try:
        result = open_session(conn, store, signing_key, username)
    except SessionError as exc:
        return templates.TemplateResponse("login.html", {"request": request, "error": str(exc)})
    except SecretStoreError:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Хранилище секретов недоступно"})
    finally:
        conn.close()

    response = RedirectResponse(url="/sessions", status_code=303)
    response.set_cookie(key="session_id", value=result["session_id"], httponly=True)
    response.set_cookie(key="username", value=username)
    response.set_cookie(key="refresh_token", value=result["refresh_token"], httponly=True)
    return response


@router.post("/web/auth/register")
async def web_register(request: Request):
    """Web form регистрация — принимает форму и редиректит на страницу сессий."""
    form = await request.form()
    username = form.get("username", "")
    password = form.get("password", "")
    confirm = form.get("confirm", "")

    conn = _get_conn()
    store = _get_store()
    signing_key = _get_signing_key()

    from app import auth_system as backend_auth_system
    ok, message = backend_auth_system.register_user(username, password, confirm)
    if not ok:
        return templates.TemplateResponse("register.html", {"request": request, "error": message})

    try:
        result = open_session(conn, store, signing_key, username)
    except SessionError as exc:
        return templates.TemplateResponse("register.html", {"request": request, "error": str(exc)})
    except SecretStoreError:
        return templates.TemplateResponse("register.html", {"request": request, "error": "Хранилище секретов недоступно"})
    finally:
        conn.close()

    response = RedirectResponse(url="/sessions", status_code=303)
    response.set_cookie(key="session_id", value=result["session_id"], httponly=True)
    response.set_cookie(key="username", value=username)
    response.set_cookie(key="refresh_token", value=result["refresh_token"], httponly=True)
    return response