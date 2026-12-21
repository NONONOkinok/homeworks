"""Маршруты бэкенд-API: регистрация, вход, управление сессиями, ротация токенов, файловое хранилище."""

from __future__ import annotations

import sqlite3
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Form, UploadFile, File
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi import Depends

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
from app.mandatory_service import MandatoryService, MandatoryServiceError
from app.file_storage import FileStorageService, FileStorageError
from app.mandatory_access import (
    OPERATION_READ,
    OPERATION_WRITE,
    OPERATION_UPDATE,
    OPERATION_DELETE,
    OPERATION_DOWNLOAD,
    OPERATION_CHANGE_CLASSIFICATION,
    is_security_level_at_least,
)
from app.models import (
    RegisterRequest, RegisterResponse,
    LoginRequest, LoginResponse,
    SessionsListResponse, SessionInfo,
    RefreshResponse, RevokeResponse,
    RestoreRequest, RestoreResponse,
    ErrorResponse,
    SecurityLevelInfo, UserClearanceInfo,
    ProtectedObjectInfo, SessionSecurityStateInfo, AccessHistoryInfo,
    AccessCheckRequest, AccessCheckResponse,
    FileUploadRequest, FileUploadResponse,
    FileInfoResponse, FileListResponse,
    FileMetadataUpdateRequest, FileClassificationChangeRequest,
    AccessHistoryResponse, SessionSecurityStateResponse,
)

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")

# Кэш секрета подписи (загружается один раз при старте)
_signing_key: bytes | None = None

security = HTTPBearer(auto_error=False)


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


def _get_mandatory_service(conn: sqlite3.Connection) -> MandatoryService:
    store = _get_store()
    signing_key = _get_signing_key()
    return MandatoryService(conn, store, signing_key)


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

    # Генерируем Proof Key для веб-UI (доступен JavaScript для чтения из куки)
    conn2 = _get_conn()
    try:
        private_key = load_private_key(store, result["session_id"])
        web_proof = create_proof(private_key, result["session_id"], "access_refresh")
    except (ProofError, SecretStoreError):
        web_proof = ""
    finally:
        conn2.close()

    response = RedirectResponse(url="/sessions", status_code=303)
    response.set_cookie(key="session_id", value=result["session_id"], httponly=True)
    response.set_cookie(key="username", value=username)
    response.set_cookie(key="refresh_token", value=result["refresh_token"], httponly=True)
    # Доступные JavaScript куки для работы с файловым хранилищем через API
    response.set_cookie(key="web_access_token", value=result["access_token"], httponly=False)
    response.set_cookie(key="web_proof", value=web_proof, httponly=False)
    return response


@router.post("/web/generate-proof")
async def web_generate_proof(request: Request):
    """Генерирует новый Proof Key для текущей веб-сессии.

    Возвращает proof строку, которую клиент может использовать
    для одного вызова API файловое хранилище.
    """
    session_id = request.cookies.get("session_id")
    if not session_id:
        raise HTTPException(status_code=401, detail="Сессия не найдена")

    conn = _get_conn()
    store = _get_store()
    try:
        # Проверяем что сессия активна
        row = conn.execute(
            "SELECT state FROM sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if row is None or row["state"] != "active":
            raise HTTPException(status_code=401, detail="Сессия не активна")

        private_key = load_private_key(store, session_id)
        proof = create_proof(private_key, session_id, "access_refresh")
    except (ProofError, SecretStoreError) as exc:
        raise HTTPException(status_code=500, detail="Не удалось сгенерировать Proof Key")
    except HTTPException:
        raise
    finally:
        conn.close()

    return {"proof": proof}


# =====================================================================
# Файловое хранилище — API маршруты
# Все маршруты требуют Authorization: Bearer <access_token> и
# заголовок X-Proof для подтверждения владения сессией.
# =====================================================================


def _require_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)) -> str:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Требуется токен доступа")
    return credentials.credentials


def _require_proof(x_proof: Optional[str] = None) -> str:
    if not x_proof:
        raise HTTPException(status_code=400, detail="Требуется Proof Key (X-Proof)")
    return x_proof


@router.post("/files/upload", response_model=FileUploadResponse)
async def api_upload_file(
    file: UploadFile = File(...),
    security_level_id: int = Form(1),
    filename_override: Optional[str] = Form(None),
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Загрузить файл в хранилище с мандатной проверкой доступа."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)

    try:
        file_data = await file.read()
        original_name = filename_override or file.filename or "unknown"

        # 1. Авторизация сессии
        auth_result = ms._authorize_session(access_token)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key
        ms._verify_proof(session_id, proof, OPERATION_WRITE)

        # 3. Проверяем допуск пользователя — новый файл не может быть выше допуска
        user_clearance = ms._get_user_clearance(user_id)
        if not is_security_level_at_least(user_clearance, security_level_id):
            raise HTTPException(
                status_code=403,
                detail="Уровень файла превышает допуск пользователя",
            )

        # 4. HWM проверка: новый файл не может быть ниже текущего HWM (No Write Down)
        session_hwm = ms._get_session_hwm_level_id(session_id)
        if session_hwm is None:
            session_hwm = user_clearance
        if not is_security_level_at_least(security_level_id, session_hwm):
            raise HTTPException(
                status_code=403,
                detail="Нельзя создать файл ниже текущего HWM сессии",
            )

        # 5. Загружаем файл
        fs = FileStorageService(conn)
        uploaded = fs.upload_file(
            owner_id=user_id,
            original_filename=original_name,
            file_data=file_data,
            mime_type=file.content_type,
            security_level_id=security_level_id,
        )

        # 6. Логируем успешную операцию
        import time
        now = int(time.time())
        ms._record_access_history(
            user_id, session_id, uploaded.id, OPERATION_WRITE,
            "allowed", "Файл загружен",
            session_hwm, None, now,
        )
        ms._record_security_event(
            "mandatory_write", "allowed", user_id, session_id, uploaded.id,
            "Файл загружен", now,
        )

        return FileUploadResponse(
            object_id=uploaded.id,
            filename=uploaded.filename,
            storage_path=uploaded.storage_path,
            mime_type=uploaded.mime_type,
            size=uploaded.size,
            security_level_id=uploaded.security_level_id,
            checksum=uploaded.checksum,
            created_at=uploaded.created_at,
        )
    except MandatoryServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except FileStorageError as exc:
        raise HTTPException(status_code=400, detail=exc.message)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        conn.close()


@router.get("/files", response_model=FileListResponse)
async def api_list_files(
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Получить список файлов пользователя с мандатной проверкой."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    try:
        decision, files = ms.check_file_list(access_token)
        return FileListResponse(
            files=[
                FileInfoResponse(
                    object_id=f.id,
                    filename=f.filename,
                    storage_path=f.storage_path,
                    mime_type=f.mime_type,
                    size=f.size,
                    security_level_id=f.security_level_id,
                    checksum=f.checksum,
                    created_at=f.created_at,
                    updated_at=f.updated_at,
                    deleted_at=f.deleted_at,
                )
                for f in files
            ]
        )
    finally:
        conn.close()


@router.get("/files/{object_id}", response_model=FileInfoResponse)
async def api_get_file_info(
    object_id: str,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Получить метаданные файла."""
    conn = _get_conn()
    fs = FileStorageService(conn)
    try:
        info = fs.get_file_info(object_id)
        return FileInfoResponse(
            object_id=info.id,
            filename=info.filename,
            storage_path=info.storage_path,
            mime_type=info.mime_type,
            size=info.size,
            security_level_id=info.security_level_id,
            checksum=info.checksum,
            created_at=info.created_at,
            updated_at=info.updated_at,
            deleted_at=info.deleted_at,
        )
    except FileStorageError as exc:
        if exc.code == "not_found":
            raise HTTPException(status_code=404, detail="Файл не найден")
        raise HTTPException(status_code=400, detail=exc.message)
    finally:
        conn.close()


@router.get("/files/{object_id}/download")
async def api_download_file(
    object_id: str,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Скачать файл с мандатной проверкой доступа."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    try:
        decision, data = ms.check_file_read(access_token, object_id, proof)
        info = decision  # check_file_read уже загрузил файл
        # Нужно получить метаданные для content-type и filename
        fs = FileStorageService(conn)
        file_info = fs.get_file_info(object_id)
        return Response(
            content=data,
            media_type=file_info.mime_type or "application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{file_info.filename}"',
                "X-Object-ID": object_id,
            },
        )
    except MandatoryServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except FileStorageError as exc:
        if exc.code == "not_found":
            raise HTTPException(status_code=404, detail="Файл не найден")
        if exc.code == "checksum_mismatch":
            raise HTTPException(status_code=500, detail="Ошибка целостности файла")
        raise HTTPException(status_code=400, detail=exc.message)
    finally:
        conn.close()


@router.patch("/files/{object_id}", response_model=FileInfoResponse)
async def api_update_file_metadata(
    object_id: str,
    req: FileMetadataUpdateRequest,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Обновить метаданные файла с мандатной проверкой (WRITE)."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    fs = FileStorageService(conn)
    try:
        # 1. Авторизация
        auth_result = ms._authorize_session(access_token)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key
        ms._verify_proof(session_id, proof, OPERATION_WRITE)

        # 3. Проверяем существование файла
        try:
            file_info = fs.get_file_info(object_id)
        except FileStorageError as exc:
            if exc.code == "not_found":
                raise HTTPException(status_code=404, detail="Файл не найден")
            raise HTTPException(status_code=400, detail=exc.message)

        # 4. Определяем новый уровень классификации
        new_level_id = req.security_level_id if req.security_level_id is not None else file_info.security_level_id

        # 5. Мандатная проверка WRITE (No Write Down: новый уровень >= HWM)
        decision = ms.mas.check_access(
            user_id=user_id,
            session_id=session_id,
            operation=OPERATION_WRITE,
            object_id=object_id,
            object_level_id=new_level_id,
        )
        if not decision.allowed:
            raise HTTPException(status_code=403, detail=decision.reason or "Запись запрещена")

        # 6. Пользователь не может установить уровень выше своего допуска
        user_clearance = ms._get_user_clearance(user_id)
        if not is_security_level_at_least(user_clearance, new_level_id):
            raise HTTPException(
                status_code=403,
                detail="Уровень файла превышает допуск пользователя",
            )

        # 7. Обновляем метаданные
        updated = fs.update_metadata(
            object_id,
            filename=req.filename,
            mime_type=req.mime_type,
            security_level_id=new_level_id,
        )

        # 8. Логируем
        import time
        now = int(time.time())
        ms._record_access_history(
            user_id, session_id, object_id, OPERATION_UPDATE,
            "allowed", "Метаданные обновлены",
            decision.session_hwm_level_id, None, now,
        )
        ms._record_security_event(
            "mandatory_update", "allowed", user_id, session_id, object_id,
            "Метаданные обновлены", now,
        )

        return FileInfoResponse(
            object_id=updated.id,
            filename=updated.filename,
            storage_path=updated.storage_path,
            mime_type=updated.mime_type,
            size=updated.size,
            security_level_id=updated.security_level_id,
            checksum=updated.checksum,
            created_at=updated.created_at,
            updated_at=updated.updated_at,
            deleted_at=updated.deleted_at,
        )
    except HTTPException:
        raise
    except MandatoryServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except FileStorageError as exc:
        raise HTTPException(status_code=400, detail=exc.message)
    finally:
        conn.close()


@router.delete("/files/{object_id}", response_model=dict)
async def api_delete_file(
    object_id: str,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Удалить файл с мандатной проверкой доступа."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    try:
        decision = ms.check_file_delete(access_token, object_id, proof)
        return {"ok": True, "object_id": object_id}
    except MandatoryServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except FileStorageError as exc:
        if exc.code == "not_found":
            raise HTTPException(status_code=404, detail="Файл не найден")
        raise HTTPException(status_code=400, detail=exc.message)
    finally:
        conn.close()


@router.post("/files/{object_id}/classification", response_model=FileInfoResponse)
async def api_change_classification(
    object_id: str,
    req: FileClassificationChangeRequest,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Изменить уровень конфиденциальности файла."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    try:
        decision = ms.check_file_change_classification(
            access_token, object_id, req.new_security_level_id, proof
        )
        info = fs_get_info = None
        # Получаем обновлённые метаданные
        fs = FileStorageService(conn)
        file_info = fs.get_file_info(object_id)
        return FileInfoResponse(
            object_id=file_info.id,
            filename=file_info.filename,
            storage_path=file_info.storage_path,
            mime_type=file_info.mime_type,
            size=file_info.size,
            security_level_id=file_info.security_level_id,
            checksum=file_info.checksum,
            created_at=file_info.created_at,
            updated_at=file_info.updated_at,
            deleted_at=file_info.deleted_at,
        )
    except MandatoryServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except FileStorageError as exc:
        if exc.code == "not_found":
            raise HTTPException(status_code=404, detail="Файл не найден")
        raise HTTPException(status_code=400, detail=exc.message)
    finally:
        conn.close()


@router.get("/access-history", response_model=list[AccessHistoryResponse])
async def api_access_history(
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
    limit: int = 100,
):
    """Получить историю операций мандатного доступа."""
    conn = _get_conn()
    try:
        # Получаем user_id из токена для фильтрации
        from app.token_manager import verify_access_token
        signing_key = _get_signing_key()
        claims = verify_access_token(access_token, signing_key)
        user_id = claims["sub"]

        rows = conn.execute(
            """
            SELECT id, user_id, session_id, object_id, operation, result, reason,
                   previous_level_id, new_level_id, created_at
            FROM access_history
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()

        return [
            AccessHistoryResponse(
                id=r["id"],
                user_id=r["user_id"],
                session_id=r["session_id"],
                object_id=r["object_id"],
                operation=r["operation"],
                result=r["result"],
                reason=r["reason"],
                previous_level_id=r["previous_level_id"],
                new_level_id=r["new_level_id"],
                created_at=r["created_at"],
            )
            for r in rows
        ]
    finally:
        conn.close()


@router.get("/admin/access-history", response_model=list[AccessHistoryResponse])
async def api_admin_access_history(
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
    limit: int = 500,
):
    """Получить полную историю операций мандатного доступа (все пользователи).

    Записи аудита доступны только на чтение — через API нет способа
    изменить или удалить существующие записи.
    """
    conn = _get_conn()
    try:
        rows = conn.execute(
            """
            SELECT id, user_id, session_id, object_id, operation, result, reason,
                   previous_level_id, new_level_id, created_at
            FROM access_history
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        return [
            AccessHistoryResponse(
                id=r["id"],
                user_id=r["user_id"],
                session_id=r["session_id"],
                object_id=r["object_id"],
                operation=r["operation"],
                result=r["result"],
                reason=r["reason"],
                previous_level_id=r["previous_level_id"],
                new_level_id=r["new_level_id"],
                created_at=r["created_at"],
            )
            for r in rows
        ]
    finally:
        conn.close()


@router.get("/session-security-state/{session_id}", response_model=SessionSecurityStateResponse)
async def api_session_security_state(
    session_id: str,
    access_token: str = Depends(_require_auth),
    proof: str = Depends(_require_proof),
):
    """Получить состояние безопасности сессии (HWM)."""
    conn = _get_conn()
    ms = _get_mandatory_service(conn)
    try:
        state = ms.get_session_security_state(session_id)
        if state is None:
            raise HTTPException(status_code=404, detail="Сессия не найдена")
        return SessionSecurityStateResponse(
            session_id=session_id,
            initial_level_id=state["initial_level_id"],
            current_hwm_level_id=state["current_hwm_level_id"],
            updated_at=state["updated_at"],
        )
    finally:
        conn.close()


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

    # Генерируем Proof Key для веб-UI
    conn2 = _get_conn()
    try:
        private_key = load_private_key(store, result["session_id"])
        web_proof = create_proof(private_key, result["session_id"], "access_refresh")
    except (ProofError, SecretStoreError):
        web_proof = ""
    finally:
        conn2.close()

    response = RedirectResponse(url="/sessions", status_code=303)
    response.set_cookie(key="session_id", value=result["session_id"], httponly=True)
    response.set_cookie(key="username", value=username)
    response.set_cookie(key="refresh_token", value=result["refresh_token"], httponly=True)
    response.set_cookie(key="web_access_token", value=result["access_token"], httponly=False)
    response.set_cookie(key="web_proof", value=web_proof, httponly=False)
    return response