"""
Независимые сессии одного пользователя.

Простыми словами. Каждый успешный вход заводит отдельную карточку сессии.
Второй вход не закрывает первую. Закрыть можно одну карточку или все карточки
этого человека. Короткий пропуск JWT сам по себе сессию не продлевает и не
оставляет её живой: перед действием карточка читается из базы заново.

Технически сессия сначала записывается как pending. Действующей она становится
только после того, как Refresh Token сохранён в хранилище и его хеш отмечен
current. Чужие сессии эта операция не меняет. Обновление токена заменяет
только пару этой сессии.
"""

from __future__ import annotations

import sqlite3
import uuid

from refresh_token import (
    RefreshTokenError,
    issue_refresh_token,
    rotate_refresh_token,
    verify_refresh_token,
)
from secret_store import SecretStore, SecretStoreError, delete_refresh_secret, load_refresh_secret
from security import ABSOLUTE_SESSION_TTL_SECONDS, REFRESH_TTL_SECONDS
from token_manager import (
    ACCESS_TTL_SECONDS,
    AccessTokenError,
    issue_access_token,
    verify_access_token,
)
from proof_manager import (
    ProofError,
    create_proof,
    create_proof_keypair,
    delete_proof_key,
    load_private_key,
    verify_and_consume_proof,
)
from mandatory_access import MandatoryAccessService

# Идентификатор текущего экземпляра приложения (runtime).
# Генерируется один раз при запуске процесса.
RUNTIME_ID = str(uuid.uuid4())

# Срок аренды сессии (seconds). Экземпляр должен продлевать аренду
# чаще, чем этот интервал, иначе сессия может быть захвачена другим процессом.
LEASE_TTL_SECONDS = 5 * 60  # 5 минут

# За сколько секунд до истечения аренды начинать продление.
LEASE_RENEW_LEEWAY_SECONDS = 60


class SessionError(Exception):
    """Сессия отклонена. Текст не содержит токены и секреты."""

    def __init__(self, code: str):
        self.code = code
        super().__init__("Сессия отклонена")


def open_session(
    conn: sqlite3.Connection,
    store: SecretStore,
    signing_key: bytes,
    username: str,
    now: int | None = None,
) -> dict:
    """Создаёт независимую сессию с отдельной парой Proof Key."""
    if not isinstance(signing_key, bytes) or len(signing_key) != 32:
        raise ValueError("Секрет HS256 должен быть 32 байтами")

    opened_at = _clock(now)
    user = _user_by_name(conn, username)
    session_id = str(uuid.uuid4())

    try:
        proof_keys = create_proof_keypair(store, session_id)
    except ProofError:
        raise SessionError("proof_storage") from None

    # Абсолютный срок жизни сессии фиксируется при создании и никогда не продлевается.
    absolute_expires_at = opened_at + ABSOLUTE_SESSION_TTL_SECONDS
    # Скользящий срок не может превышать абсолютный.
    refresh_expires_at = min(opened_at + REFRESH_TTL_SECONDS, absolute_expires_at)

    try:
        conn.execute(
            """
            INSERT INTO sessions (
                id, user_id, created_at, last_activity_at, expires_at, absolute_expires_at, state,
                proof_key_id, proof_public_key
            )
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                session_id,
                user["user_id"],
                opened_at,
                opened_at,
                refresh_expires_at,
                absolute_expires_at,
                proof_keys["key_id"],
                proof_keys["public_key"],
            ),
        )
        conn.commit()

        issued = issue_refresh_token(
            conn,
            store,
            session_id,
            now=opened_at,
        )

        activated = conn.execute(
            """
            UPDATE sessions
            SET state = 'active'
            WHERE id = ? AND state = 'pending'
            """,
            (session_id,),
        )

        if activated.rowcount != 1:
            raise SessionError("storage")

        conn.commit()

    except (RefreshTokenError, SecretStoreError, sqlite3.Error, SessionError):
        conn.rollback()
        _close_pending(conn, store, session_id, opened_at)

        try:
            delete_proof_key(store, session_id)
        except ProofError:
            pass

        raise SessionError("storage") from None

    # Инициализируем состояние мандатной безопасности сессии (HWM).
    # HWM устанавливается на уровень постоянного допуска пользователя.
    mas = MandatoryAccessService(conn)
    mas.initialize_session_on_create(session_id, username, opened_at)

    access_token = issue_access_token(
        user["user_id"],
        session_id,
        signing_key,
        now=opened_at,
    )

    return {
        "session_id": session_id,
        "user_id": user["user_id"],
        "proof_key_id": proof_keys["key_id"],
        "proof_public_key": proof_keys["public_key"],
        "token_id": issued["token_id"],
        "access_token": access_token,
        "refresh_token": issued["refresh_token"],
        "access_expires_at": opened_at + ACCESS_TTL_SECONDS,
        "refresh_expires_at": issued["expires_at"],
    }


def authorize(
    conn: sqlite3.Connection,
    signing_key: bytes,
    access_token: str,
    now: int | None = None,
) -> dict:
    """
    Проверяет пропуск и заново читает сессию из SQLite.

    Верная подпись и ненаступивший exp не достаточны. Отозванная, истёкшая
    или чужая сессия отклоняется. Срок сессии эта проверка не продлевает.
    """
    checked_at = _clock(now)
    claims = verify_access_token(access_token, signing_key, now=checked_at)
    row = conn.execute(
        """
        SELECT s.user_id, s.state, s.expires_at, s.absolute_expires_at, u.status
        FROM sessions s
        JOIN users u ON u.user_id = s.user_id
        WHERE s.id = ?
        """,
        (claims["sid"],),
    ).fetchone()
    if row is None or row["user_id"] != claims["sub"]:
        raise SessionError("revoked")
    if row["status"] != "active":
        raise SessionError("disabled")
    # Проверка абсолютного срока жизни сессии
    if row["absolute_expires_at"] is not None and checked_at >= row["absolute_expires_at"]:
        conn.execute(
            """
            UPDATE sessions
            SET state = 'expired'
            WHERE id = ? AND state = 'active'
            """,
            (claims["sid"],),
        )
        conn.commit()
        raise SessionError("expired")
    if row["state"] == "active" and row["expires_at"] <= checked_at:
        conn.execute(
            """
            UPDATE sessions
            SET state = 'expired'
            WHERE id = ? AND state = 'active'
            """,
            (claims["sid"],),
        )
        conn.commit()
        raise SessionError("expired")
    if row["state"] != "active":
        raise SessionError("revoked")
    # Фиксируем время последней активности только при успешной проверке.
    conn.execute(
        """
        UPDATE sessions
        SET last_activity_at = ?
        WHERE id = ? AND state = 'active'
        """,
        (checked_at, claims["sid"]),
    )
    conn.commit()
    return {
        "user_id": claims["sub"],
        "session_id": claims["sid"],
        "access_expires_at": claims["exp"],
        "session_expires_at": row["expires_at"],
        "absolute_expires_at": row["absolute_expires_at"],
    }

def refresh_access_token(
    conn: sqlite3.Connection,
    store: SecretStore,
    refresh_token: str,
    proof: str,
    signing_key: bytes,
    now: int | None = None,
) -> dict:
    """
    Обновляет только Access Token.

    Refresh Token остаётся прежним. Для операции требуется
    одноразовое доказательство владения ключом этой сессии.
    """
    checked_at = _clock(now)

    try:
        token_data = verify_refresh_token(
            conn,
            store,
            refresh_token,
            now=checked_at,
        )

        session = conn.execute(
            """
            SELECT s.user_id, s.proof_public_key, s.state, u.status
            FROM sessions s
            JOIN users u ON u.user_id = s.user_id
            WHERE s.id = ?
            """,
            (token_data["session_id"],),
        ).fetchone()

        if session is None or session["state"] != "active":
            raise SessionError("revoked")

        if session["status"] != "active":
            raise SessionError("disabled")

        if not session["proof_public_key"]:
            raise SessionError("proof_missing")

        verify_and_consume_proof(
            conn,
            session["proof_public_key"],
            proof,
            token_data["session_id"],
            "access_refresh",
            now=checked_at,
        )

        access_token = issue_access_token(
            session["user_id"],
            token_data["session_id"],
            signing_key,
            now=checked_at,
        )

        conn.commit()

        return {
            "session_id": token_data["session_id"],
            "user_id": session["user_id"],
            "access_token": access_token,
            "access_expires_at": checked_at + ACCESS_TTL_SECONDS,
            "refresh_token": refresh_token,
            "refresh_expires_at": token_data["expires_at"],
        }

    except ProofError as exc:
        conn.rollback()
        raise SessionError(f"proof_{exc.code}") from None

    except RefreshTokenError as exc:
        conn.rollback()
        raise SessionError(exc.code) from None

def list_sessions(
    conn: sqlite3.Connection,
    user_id: str,
    now: int | None = None,
) -> list[dict]:
    """Активные сессии пользователя. Токены и хеши в список не входят."""
    checked_at = _clock(now)
    conn.execute(
        """
        UPDATE sessions
        SET state = 'expired'
        WHERE user_id = ? AND state = 'active'
          AND (expires_at <= ?
               OR (absolute_expires_at IS NOT NULL AND absolute_expires_at <= ?))
        """,
        (user_id, checked_at, checked_at),
    )
    conn.commit()
    rows = conn.execute(
        """
        SELECT id, created_at, last_activity_at, expires_at, absolute_expires_at, state
        FROM sessions
        WHERE user_id = ? AND state = 'active'
        ORDER BY created_at, id
        """,
        (user_id,),
    ).fetchall()
    return [
        {
            "session_id": row["id"],
            "created_at": row["created_at"],
            "last_activity_at": row["last_activity_at"],
            "expires_at": row["expires_at"],
            "absolute_expires_at": row["absolute_expires_at"],
            "state": row["state"],
        }
        for row in rows
    ]

def revoke_session(
    conn: sqlite3.Connection,
    store: SecretStore,
    session_id: str,
    reason: str,
    now: int | None = None,
) -> None:
    """Закрывает одну сессию. Остальные сессии того же пользователя не трогает."""
    checked_at = _clock(now)
    row = conn.execute(
        "SELECT state FROM sessions WHERE id = ?",
        (session_id,),
    ).fetchone()
    if row is None:
        raise SessionError("no_session")
    if row["state"] == "pending":
        _close_pending(conn, store, session_id, checked_at)
        return
    if row["state"] == "active":
        conn.execute(
            """
            UPDATE sessions
            SET state = 'revoked', revoked_at = ?, revoke_reason = ?
            WHERE id = ? AND state = 'active'
            """,
            (checked_at, reason, session_id),
        )
        conn.execute(
            """
            UPDATE refresh_tokens
            SET state = 'revoked'
            WHERE session_id = ? AND state IN ('current', 'staged')
            """,
            (session_id,),
        )
        conn.commit()
    _delete_session_secrets(store, conn, session_id)


def revoke_all_sessions(
    conn: sqlite3.Connection,
    store: SecretStore,
    user_id: str,
    now: int | None = None,
) -> None:
    """Закрывает все незавершённые сессии одного пользователя."""
    rows = conn.execute(
        """
        SELECT id FROM sessions
        WHERE user_id = ? AND state IN ('active', 'pending')
        """,
        (user_id,),
    ).fetchall()
    for row in rows:
        revoke_session(conn, store, row["id"], "revoke_all", now=now)


def recover_pending_sessions(
    conn: sqlite3.Connection,
    store: SecretStore,
    now: int | None = None,
) -> int:
    """
    Снимает сессии, которые так и не стали активными.

    Незавершённый вход не превращается в действующую сессию: иначе старый
    черновик мог бы ожить после сбоя. Уже активные сессии не изменяются.
    """
    checked_at = _clock(now)
    rows = conn.execute(
        "SELECT id FROM sessions WHERE state = 'pending'"
    ).fetchall()
    closed = 0
    for row in rows:
        if _close_pending(conn, store, row["id"], checked_at):
            closed += 1
    return closed



def refresh_session_token(
    conn: sqlite3.Connection,
    store: SecretStore,
    refresh_token: str,
    proof: str,
    signing_key: bytes,
    now: int | None = None,
) -> dict:
    """Заменяет Refresh Token после проверки Proof Key."""

    try:
        return rotate_refresh_token(
            conn=conn,
            store=store,
            signing_key=signing_key,
            refresh_token=refresh_token,
            proof=proof,
            now=now,
        )
    except RefreshTokenError as exc:
        raise SessionError(exc.code) from None


def acquire_lease(
    conn: sqlite3.Connection,
    session_id: str,
    now: int | None = None,
) -> bool:
    """Атомарно получает право использования сессии (runtime-аренду)."""
    checked_at = _clock(now)
    updated = conn.execute(
        """
        UPDATE sessions
        SET runtime_owner = ?, runtime_expires_at = ?
        WHERE id = ?
          AND (runtime_owner IS NULL
               OR runtime_expires_at IS NULL
               OR runtime_expires_at <= ?)
        """,
        (RUNTIME_ID, checked_at + LEASE_TTL_SECONDS, session_id, checked_at),
    )
    conn.commit()
    return updated.rowcount == 1


def release_lease(
    conn: sqlite3.Connection,
    session_id: str,
    now: int | None = None,
) -> None:
    """Освобождает runtime-аренду сессии при нормальном завершении."""
    _clock(now)
    conn.execute(
        """
        UPDATE sessions
        SET runtime_owner = NULL, runtime_expires_at = NULL
        WHERE id = ? AND runtime_owner = ?
        """,
        (session_id, RUNTIME_ID),
    )
    conn.commit()


def extend_lease(
    conn: sqlite3.Connection,
    session_id: str,
    now: int | None = None,
) -> bool:
    """Продлевает runtime-аренду сессии."""
    checked_at = _clock(now)
    updated = conn.execute(
        """
        UPDATE sessions
        SET runtime_expires_at = ?
        WHERE id = ? AND runtime_owner = ?
        """,
        (checked_at + LEASE_TTL_SECONDS, session_id, RUNTIME_ID),
    )
    conn.commit()
    return updated.rowcount == 1


def lease_is_ours(
    conn: sqlite3.Connection,
    session_id: str,
    now: int | None = None,
) -> bool:
    """Проверяет, принадлежит ли аренда сессии текущему экземпляру."""
    checked_at = _clock(now)
    row = conn.execute(
        "SELECT runtime_owner, runtime_expires_at FROM sessions WHERE id = ?",
        (session_id,),
    ).fetchone()
    if row is None:
        return False
    if row["runtime_owner"] != RUNTIME_ID:
        return False
    if row["runtime_expires_at"] is not None and row["runtime_expires_at"] <= checked_at:
        return False
    return True


def save_app_state(
    conn: sqlite3.Connection,
    session_id: str,
    user_id: str,
    token_id: str | None,
    now: int | None = None,
) -> None:
    """Сохраняет устойчивое состояние сессии между запусками."""
    checked_at = _clock(now)
    conn.execute(
        """
        INSERT INTO app_state (key, value, updated_at)
        VALUES ('session_id', ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (session_id, checked_at),
    )
    conn.execute(
        """
        INSERT INTO app_state (key, value, updated_at)
        VALUES ('user_id', ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (user_id, checked_at),
    )
    if token_id is not None:
        conn.execute(
            """
            INSERT INTO app_state (key, value, updated_at)
            VALUES ('current_token_id', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (token_id, checked_at),
        )
    conn.commit()


def load_app_state(conn: sqlite3.Connection) -> dict:
    """Загружает устойчивое состояние сессии из БД."""
    rows = conn.execute("SELECT key, value FROM app_state").fetchall()
    return {row["key"]: row["value"] for row in rows}


def clear_app_state(conn: sqlite3.Connection) -> None:
    """Очищает устойчивое состояние (при выходе из сессии)."""
    conn.execute("DELETE FROM app_state")
    conn.commit()


def restore_session(
    conn: sqlite3.Connection,
    store: SecretStore,
    signing_key: bytes,
    session_id: str,
    now: int | None = None,
) -> dict:
    """
    Восстанавливает существующую сессию после перезапуска.

    Новая пара токенов выпускается внутри той же сессии (session_id не меняется).
    Проверяются: состояние сессии, абсолютный срок, срок Refresh Token,
    наличие закрытого Proof Key, доступность Keyring.

    Возвращает словарь с новыми токенами и метаданными сессии.
    """
    checked_at = _clock(now)

    session = conn.execute(
        """
        SELECT s.id, s.user_id, s.state, s.expires_at,
               s.absolute_expires_at, s.last_activity_at,
               s.proof_public_key, u.status
        FROM sessions s
        JOIN users u ON u.user_id = s.user_id
        WHERE s.id = ?
        """,
        (session_id,),
    ).fetchone()

    if session is None:
        raise SessionError("no_session")

    if session["state"] != "active":
        raise SessionError("revoked")

    if session["status"] != "active":
        raise SessionError("disabled")

    if (
        session["absolute_expires_at"] is not None
        and checked_at >= session["absolute_expires_at"]
    ):
        conn.execute(
            """
            UPDATE sessions SET state = 'expired'
            WHERE id = ? AND state = 'active'
            """,
            (session_id,),
        )
        conn.commit()
        raise SessionError("expired")

    if not acquire_lease(conn, session_id, now=checked_at):
        raise SessionError("lease_held_by_another")

    try:
        token_row = conn.execute(
            """
            SELECT id, token_hash, expires_at, state
            FROM refresh_tokens
            WHERE session_id = ? AND state = 'current'
            ORDER BY issued_at DESC
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()

        if token_row is None:
            raise SessionError("no_token")

        if token_row["expires_at"] <= checked_at:
            raise SessionError("token_expired")

        try:
            stored_token = load_refresh_secret(store, token_row["id"])
        except SecretStoreError:
            raise SessionError("keyring_unavailable")

        if stored_token is None:
            raise SessionError("token_missing_from_store")

        try:
            _ = load_private_key(store, session_id)
        except ProofError:
            raise SessionError("proof_key_missing")

        proof = create_proof(
            load_private_key(store, session_id),
            session_id,
            "refresh_rotation",
            now=checked_at,
        )

        rotated = rotate_refresh_token(
            conn,
            store,
            signing_key,
            stored_token,
            proof,
            now=checked_at,
        )

        save_app_state(
            conn, session_id, session["user_id"], rotated["token_id"], now=checked_at
        )

        # Убедиться, что состояние мандатной безопасности сессии существует.
        # HWM восстанавливается из session_security_state и не сбрасывается
        # при ротации токенов или перезапуске приложения.
        mas = MandatoryAccessService(conn)
        mas.initialize_session_on_create(session_id, session["user_id"], checked_at)

        return {
            "session_id": rotated["session_id"],
            "user_id": rotated["user_id"],
            "access_token": rotated["access_token"],
            "refresh_token": rotated["refresh_token"],
            "access_expires_at": rotated["access_expires_at"],
            "refresh_expires_at": rotated["refresh_expires_at"],
            "token_id": rotated["token_id"],
        }
    except SessionError:
        release_lease(conn, session_id, now=checked_at)
        raise
    except (RefreshTokenError, ProofError, SecretStoreError) as exc:
        release_lease(conn, session_id, now=checked_at)
        raise SessionError(str(exc)) from exc


def _user_by_name(conn: sqlite3.Connection, username: str) -> sqlite3.Row:
    if not isinstance(username, str) or username.strip() == "":
        raise SessionError("no_user")
    row = conn.execute(
        "SELECT user_id, status FROM users WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    if row is None:
        raise SessionError("no_user")
    if row["status"] != "active":
        raise SessionError("disabled")
    return row


def _close_pending(
    conn: sqlite3.Connection,
    store: SecretStore,
    session_id: str,
    now: int,
) -> bool:
    """Убирает секрет и только потом помечает pending закрытой. False — связка не ответила."""
    token_rows = conn.execute(
        "SELECT id FROM refresh_tokens WHERE session_id = ?",
        (session_id,),
    ).fetchall()
    for token in token_rows:
        try:
            delete_refresh_secret(store, token["id"])
        except SecretStoreError:
            return False
    conn.execute(
        """
        UPDATE refresh_tokens
        SET state = 'discarded'
        WHERE session_id = ? AND state = 'staged'
        """,
        (session_id,),
    )
    conn.execute(
        """
        UPDATE refresh_tokens
        SET state = 'revoked'
        WHERE session_id = ? AND state = 'current'
        """,
        (session_id,),
    )
    conn.execute(
        """
        UPDATE sessions
        SET state = 'revoked', revoked_at = ?, revoke_reason = 'abandoned_pending'
        WHERE id = ? AND state = 'pending'
        """,
        (now, session_id),
    )
    try:
        delete_proof_key(store, session_id)
    except ProofError:
        pass
    conn.commit()
    return True


def _delete_session_secrets(
    store: SecretStore,
    conn: sqlite3.Connection,
    session_id: str,
) -> None:
    rows = conn.execute(
        "SELECT id FROM refresh_tokens WHERE session_id = ?",
        (session_id,),
    ).fetchall()
    for row in rows:
        try:
            delete_refresh_secret(store, row["id"])
        except SecretStoreError:
            continue
        try:
            delete_proof_key(store, session_id)
        except ProofError:
            pass


def _clock(now: int | None) -> int:
    if now is None:
        import time
        return int(time.time())
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("Время сессии должно быть целым числом секунд")
    return now
