"""
Тесты восстановления сессии после перезапуска, runtime-аренды,
абсолютного срока жизни и времени последней активности.
"""

import sqlite3
import time

import pytest

import auth_system
from refresh_token import RefreshTokenError, rotate_refresh_token
from secret_store import MemorySecretStore
from security import (
    ABSOLUTE_SESSION_TTL_SECONDS,
    REFRESH_TTL_SECONDS,
)
from session_manager import (
    acquire_lease,
    clear_app_state,
    extend_lease,
    lease_is_ours,
    list_sessions,
    load_app_state,
    open_session,
    release_lease,
    restore_session,
    save_app_state,
    SessionError,
)
from token_manager import ACCESS_TTL_SECONDS
from proof_manager import create_proof, load_private_key

KEY = b"k" * 32
NOW = 1_700_000_000


def _user(username: str = "alice") -> None:
    assert auth_system.db_add_user(username, "hash") is True


def _open(conn, store, username="alice", now=NOW):
    return open_session(conn, store, KEY, username, now=now)


def _rotation_proof(store, session_id, now):
    private_key = load_private_key(store, session_id)
    return create_proof(
        private_key, session_id, "refresh_rotation", now=now
    )


class TestRestoreSession:
    """Восстановление сессии после перезапуска."""

    def test_restore_preserves_session_id(self, temp_db):
        """При восстановлении session_id не меняется."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            first = _open(conn, store)
            session_id = first["session_id"]

            save_app_state(
                conn, session_id, first["user_id"], first["token_id"], now=NOW
            )

            restored = restore_session(
                conn, store, KEY, session_id, now=NOW + 10
            )

            assert restored["session_id"] == session_id
            assert restored["user_id"] == first["user_id"]
            assert restored["access_token"] != first["access_token"]
            assert restored["refresh_token"] != first["refresh_token"]
            assert store.get(f"refresh-{restored['token_id']}") == restored["refresh_token"]
        finally:
            conn.close()

    def test_restore_revoked_session_rejected(self, temp_db):
        """Отозванную сессию восстановить нельзя."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            first = _open(conn, store)
            session_id = first["session_id"]

            from session_manager import revoke_session
            revoke_session(conn, store, session_id, "logout", now=NOW)

            with pytest.raises(SessionError) as exc:
                restore_session(conn, store, KEY, session_id, now=NOW + 10)
            assert exc.value.code == "revoked"
        finally:
            conn.close()

    def test_restore_expired_session_rejected(self, temp_db):
        """Сессию с истёкшим абсолютным сроком восстановить нельзя."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            first = _open(conn, store)
            session_id = first["session_id"]

            save_app_state(
                conn, session_id, first["user_id"], first["token_id"], now=NOW
            )

            conn.execute(
                "UPDATE sessions SET absolute_expires_at = ? WHERE id = ?",
                (NOW - 1, session_id),
            )
            conn.commit()

            with pytest.raises(SessionError) as exc:
                restore_session(conn, store, KEY, session_id, now=NOW + 10)
            assert exc.value.code == "expired"
        finally:
            conn.close()

    def test_restore_expired_refresh_token_rejected(self, temp_db):
        """Сессию с истёкшим Refresh Token восстановить нельзя."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            first = _open(conn, store)
            session_id = first["session_id"]

            save_app_state(
                conn, session_id, first["user_id"], first["token_id"], now=NOW
            )

            conn.execute(
                """
                UPDATE refresh_tokens
                SET expires_at = ?
                WHERE session_id = ? AND state = 'current'
                """,
                (NOW - 1, session_id),
            )
            conn.commit()

            with pytest.raises(SessionError) as exc:
                restore_session(conn, store, KEY, session_id, now=NOW + 10)
            assert exc.value.code == "token_expired"
        finally:
            conn.close()

    def test_restore_missing_proof_key_rejected(self, temp_db):
        """Без закрытого Proof Key восстановление невозможно."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            first = _open(conn, store)
            session_id = first["session_id"]

            save_app_state(
                conn, session_id, first["user_id"], first["token_id"], now=NOW
            )

            from proof_manager import delete_proof_key
            delete_proof_key(store, session_id)

            with pytest.raises(SessionError) as exc:
                restore_session(conn, store, KEY, session_id, now=NOW + 10)
            assert exc.value.code == "proof_key_missing"
        finally:
            conn.close()


class TestLease:
    """Runtime-аренда сессии."""

    def test_acquire_and_release_lease(self, temp_db):
        """Аренду можно взять и освободить."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store)
            session_id = session["session_id"]

            assert acquire_lease(conn, session_id, now=NOW) is True
            assert lease_is_ours(conn, session_id, now=NOW) is True

            release_lease(conn, session_id, now=NOW)
            assert lease_is_ours(conn, session_id, now=NOW) is False
        finally:
            conn.close()

    def test_lease_expires_and_can_be_stolen(self, temp_db):
        """Просроченную аренду может захватить другой экземпляр."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store)
            session_id = session["session_id"]

            assert acquire_lease(conn, session_id, now=NOW) is True

            conn.execute(
                "UPDATE sessions SET runtime_expires_at = ? WHERE id = ?",
                (NOW - 1, session_id),
            )
            conn.commit()

            assert acquire_lease(conn, session_id, now=NOW + 100) is True
            assert lease_is_ours(conn, session_id, now=NOW + 100) is True
        finally:
            conn.close()

    def test_extend_lease(self, temp_db):
        """Аренду можно продлить."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store)
            session_id = session["session_id"]

            assert acquire_lease(conn, session_id, now=NOW) is True
            assert extend_lease(conn, session_id, now=NOW + 100) is True

            row = conn.execute(
                "SELECT runtime_expires_at FROM sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            assert row["runtime_expires_at"] == NOW + 100 + 300
        finally:
            conn.close()


class TestAppState:
    """Устойчивое состояние приложения между запусками."""

    def test_save_and_load_app_state(self, temp_db):
        """Состояние сохраняется и загружается."""
        conn = auth_system.get_db_connection()
        try:
            save_app_state(conn, "session-1", "user-1", "token-1", now=NOW)
            state = load_app_state(conn)
            assert state["session_id"] == "session-1"
            assert state["user_id"] == "user-1"
            assert state["current_token_id"] == "token-1"

            clear_app_state(conn)
            state = load_app_state(conn)
            assert state == {}
        finally:
            conn.close()


class TestAbsoluteTTL:
    """Абсолютный срок жизни сессии."""

    def test_new_session_has_absolute_ttl(self, temp_db):
        """Новая сессия получает абсолютный срок = created_at + 30 дней."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            row = conn.execute(
                "SELECT absolute_expires_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()
            assert row["absolute_expires_at"] == NOW + ABSOLUTE_SESSION_TTL_SECONDS
        finally:
            conn.close()

    def test_rotation_does_not_extend_absolute_ttl(self, temp_db):
        """Ротация не продлевает абсолютный срок жизни."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            original_absolute = conn.execute(
                "SELECT absolute_expires_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()["absolute_expires_at"]

            rotated = rotate_refresh_token(
                conn,
                store,
                KEY,
                session["refresh_token"],
                _rotation_proof(store, session["session_id"], NOW + 100),
                now=NOW + 100,
            )

            row = conn.execute(
                "SELECT absolute_expires_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()
            assert row["absolute_expires_at"] == original_absolute
        finally:
            conn.close()

    def test_rotation_capped_by_absolute_ttl(self, temp_db):
        """Срок Refresh Token ограничивается абсолютным сроком сессии."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            abs_expires = NOW + 3 * 24 * 60 * 60
            conn.execute(
                "UPDATE sessions SET absolute_expires_at = ? WHERE id = ?",
                (abs_expires, session["session_id"]),
            )
            conn.commit()

            rotated = rotate_refresh_token(
                conn,
                store,
                KEY,
                session["refresh_token"],
                _rotation_proof(store, session["session_id"], NOW + 2 * 24 * 60 * 60),
                now=NOW + 2 * 24 * 60 * 60,
            )

            assert rotated["refresh_expires_at"] == abs_expires
        finally:
            conn.close()


class TestLastActivity:
    """Время последней активности."""

    def test_last_activity_set_on_session_creation(self, temp_db):
        """При создании сессии last_activity_at = created_at."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            row = conn.execute(
                "SELECT last_activity_at, created_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()
            assert row["last_activity_at"] == row["created_at"] == NOW
        finally:
            conn.close()

    def test_authorize_updates_last_activity(self, temp_db):
        """Успешная authorize обновляет last_activity_at."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            from session_manager import authorize
            result = authorize(
                conn, KEY, session["access_token"], now=NOW + 50
            )

            row = conn.execute(
                "SELECT last_activity_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()
            assert row["last_activity_at"] == NOW + 50
        finally:
            conn.close()

    def test_list_sessions_includes_activity_columns(self, temp_db):
        """list_sessions возвращает last_activity_at и absolute_expires_at."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            sessions = list_sessions(conn, session["user_id"], now=NOW)
            assert len(sessions) == 1
            assert sessions[0]["session_id"] == session["session_id"]
            assert sessions[0]["last_activity_at"] == NOW
            assert sessions[0]["absolute_expires_at"] == NOW + ABSOLUTE_SESSION_TTL_SECONDS
        finally:
            conn.close()

    def test_rotation_does_not_update_last_activity(self, temp_db):
        """Ротация токенов не обновляет last_activity_at."""
        conn = auth_system.get_db_connection()
        store = MemorySecretStore()
        try:
            _user()
            session = _open(conn, store, now=NOW)

            rotate_refresh_token(
                conn,
                store,
                KEY,
                session["refresh_token"],
                _rotation_proof(store, session["session_id"], NOW + 100),
                now=NOW + 100,
            )

            row = conn.execute(
                "SELECT last_activity_at FROM sessions WHERE id = ?",
                (session["session_id"],),
            ).fetchone()
            assert row["last_activity_at"] == NOW
        finally:
            conn.close()