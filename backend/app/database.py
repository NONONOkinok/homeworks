"""
Миграции SQLite.

Существующая таблица users сохраняется. У старых строк остаются логин,
хеш пароля и дата создания. Рядом появляется постоянный user_id: он нужен
сессиям и JWT и не меняется, даже если когда-нибудь изменится логин.

Новые таблицы на этом шаге только создаются. Записывать в них сессии
будет следующий этап.
"""

import os
import sqlite3
import uuid
from datetime import datetime, timezone

# БД создаётся в папке с файлом database.py (или по переменной AUTH_DB_PATH для контейнера)
DB_FILE = os.environ.get("AUTH_DB_PATH", os.path.join(os.path.dirname(__file__), "users.db"))

# Номера миграций. Каждая применяется один раз.
_BASELINE = 1
_USERS_IDENTITY = 2
_SESSION_TABLES = 3
_PROOF_KEY_TABLES = 4
_SESSION_STATE_EXTENSIONS = 5
_MANDATORY_ACCESS = 6
_INTEGRITY_LEVELS = 7


def migrate(conn) -> None:
    """Приводит открытую базу к текущей схеме. Повторный вызов ничего не меняет."""
    _ensure_migration_table(conn)
    applied = _applied_versions(conn)

    if _BASELINE not in applied:
        _migrate_baseline(conn)
        _mark(conn, _BASELINE)

    if _USERS_IDENTITY not in applied:
        _migrate_user_identity(conn)
        _mark(conn, _USERS_IDENTITY)

    if _SESSION_TABLES not in applied:
        _migrate_session_tables(conn)
        _mark(conn, _SESSION_TABLES)

    if _PROOF_KEY_TABLES not in applied:
        _migrate_proof_key_tables(conn)
        _mark(conn, _PROOF_KEY_TABLES)

    if _SESSION_STATE_EXTENSIONS not in applied:
        _migrate_session_state_extensions(conn)
        _mark(conn, _SESSION_STATE_EXTENSIONS)

    if _MANDATORY_ACCESS not in applied:
        _migrate_mandatory_access(conn)
        _mark(conn, _MANDATORY_ACCESS)

    if _INTEGRITY_LEVELS not in applied:
        _migrate_integrity_levels(conn)
        _mark(conn, _INTEGRITY_LEVELS)


def _ensure_migration_table(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )


def _applied_versions(conn) -> set[int]:
    return {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}


def _mark(conn, version: int) -> None:
    conn.execute(
        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        (version, datetime.now(timezone.utc).isoformat()),
    )


def _migrate_baseline(conn) -> None:
    """Старая таблица пользователей. На уже заполненной базе ничего не стирает."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )


def _column_names(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _migrate_user_identity(conn) -> None:
    """
    Добавляет user_id и status.

    SQLite не даёт просто дописать столбец NOT NULL без значения по умолчанию,
    а user_id у каждой строки свой. Поэтому старая таблица копируется в новую
    внутри той же транзакции: при сбое откат вернёт прежнюю users целиком.
    """
    if "user_id" in _column_names(conn, "users"):
        return

    conn.execute(
        """
        CREATE TABLE users_new (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            user_id TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'disabled'))
        )
        """
    )
    rows = conn.execute(
        "SELECT username, password_hash, created_at FROM users"
    ).fetchall()
    for row in rows:
        conn.execute(
            """
            INSERT INTO users_new (username, password_hash, created_at, user_id, status)
            VALUES (?, ?, ?, ?, 'active')
            """,
            (row[0], row[1], row[2], str(uuid.uuid4())),
        )
    conn.execute("DROP TABLE users")
    conn.execute("ALTER TABLE users_new RENAME TO users")


def _migrate_session_tables(conn) -> None:
    """Таблицы сессий, истории Refresh Token и журнала. Данные пользователей не трогает."""
    conn.execute(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            created_at INTEGER NOT NULL,
            last_activity_at INTEGER,
            last_refreshed_at INTEGER,
            expires_at INTEGER NOT NULL,
            absolute_expires_at INTEGER,
            state TEXT NOT NULL
                CHECK (state IN ('pending', 'active', 'expired', 'revoked')),
            revoked_at INTEGER,
            revoke_reason TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE refresh_tokens (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id),
            parent_id TEXT REFERENCES refresh_tokens(id),
            replaced_by TEXT REFERENCES refresh_tokens(id),
            token_hash TEXT NOT NULL UNIQUE,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            state TEXT NOT NULL
                CHECK (state IN ('staged', 'current', 'used', 'discarded', 'revoked')),
            used_at INTEGER,
            reuse_detected_at INTEGER
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE security_events (
            id INTEGER PRIMARY KEY,
            created_at INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            result TEXT NOT NULL,
            user_id TEXT,
            username TEXT,
            session_id TEXT,
            token_id TEXT,
            detail TEXT
        )
        """
    )
    conn.execute(
        "CREATE INDEX idx_sessions_user_state ON sessions(user_id, state)"
    )
    conn.execute(
        "CREATE INDEX idx_sessions_expires ON sessions(expires_at)"
    )
    conn.execute(
        """
        CREATE UNIQUE INDEX one_current_refresh
        ON refresh_tokens(session_id) WHERE state = 'current'
        """
    )
    conn.execute(
        "CREATE INDEX idx_refresh_session_state ON refresh_tokens(session_id, state)"
    )
    conn.execute(
        "CREATE INDEX idx_refresh_replaced_by ON refresh_tokens(replaced_by)"
    )
    conn.execute(
        "CREATE INDEX idx_events_created ON security_events(created_at)"
    )
    conn.execute(
        "CREATE INDEX idx_events_session ON security_events(session_id)"
    )

def _migrate_proof_key_tables(conn) -> None:
    """
    Добавляет данные Proof Key к существующим сессиям
    и создаёт таблицу использованных доказательств.
    """

    # Добавляем поля открытого ключа.
    columns = _column_names(conn, "sessions")

    if "proof_key_id" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN proof_key_id TEXT"
        )

    if "proof_public_key" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN proof_public_key TEXT"
        )

    # Один идентификатор ключа не должен принадлежать
    # нескольким сессиям.
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_sessions_proof_key
        ON sessions(proof_key_id)
        WHERE proof_key_id IS NOT NULL
        """
    )

    # История использованных Proof.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS proof_requests (
            id INTEGER PRIMARY KEY,
            session_id TEXT NOT NULL
                REFERENCES sessions(id) ON DELETE CASCADE,
            jti TEXT NOT NULL,
            request_id TEXT NOT NULL,
            operation TEXT NOT NULL
                CHECK (
                    operation IN (
                        'access_refresh',
                        'refresh_rotation'
                    )
                ),
            created_at INTEGER NOT NULL,
            UNIQUE(session_id, jti)
        )
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_proof_requests_created
        ON proof_requests(created_at)
        """
    )


def _migrate_session_state_extensions(conn) -> None:
    """
    Добавляет поля для устойчивого хранения состояния сессии,
    абсолютного срока жизни, времени последней активности
    и runtime-блокировки.

    Для существующих активных сессий устанавливается переходный
    абсолютный срок: не позднее 30 дней с момента применения миграции,
    чтобы не вызвать внезапный массовый выход пользователей.
    """
    columns = _column_names(conn, "sessions")

    if "absolute_expires_at" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN absolute_expires_at INTEGER"
        )

    if "last_activity_at" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN last_activity_at INTEGER"
        )

    if "last_refreshed_at" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN last_refreshed_at INTEGER"
        )

    if "runtime_owner" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN runtime_owner TEXT"
        )

    if "runtime_expires_at" not in columns:
        conn.execute(
            "ALTER TABLE sessions ADD COLUMN runtime_expires_at INTEGER"
        )

    # Таблица устойчивого состояния приложения между запусками.
    # Хранит только идентификаторы и метаданные — никаких секретов.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS app_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )
        """
    )

    from datetime import datetime, timezone

    now = int(datetime.now(timezone.utc).timestamp())

    # Для существующих активных сессий устанавливаем абсолютный срок
    # не позднее 30 дней с момента миграции (переходный период).
    conn.execute(
        """
        UPDATE sessions
        SET absolute_expires_at = ?,
            last_activity_at = COALESCE(last_activity_at, created_at)
        WHERE state = 'active' AND absolute_expires_at IS NULL
        """,
        (now + 30 * 24 * 60 * 60,),
    )

    # Для всех остальных сессий, у которых нет абсолютного срока,
    # тоже ставим переходный срок (чтобы не было NULL).
    conn.execute(
        """
        UPDATE sessions
        SET absolute_expires_at = ?,
            last_activity_at = COALESCE(last_activity_at, created_at)
        WHERE absolute_expires_at IS NULL
        """,
        (now + 30 * 24 * 60 * 60,),
    )


def _migrate_mandatory_access(conn) -> None:
    """
    Таблицы мандатного управления'accès (Bell-LaPadula + HWM).

    - security_levels: справочник уровней конфиденциальности.
    - user_clearances: постоянные допуски пользователей.
    - protected_objects: метаданные защищаемых объектов (файлов).
    - session_security_state: HWM и начальный уровень каждой сессии.
    - access_history: журнал операций мандатного доступа.
    """
    # Справочник уровней безопасности.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS security_levels (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            level INTEGER NOT NULL UNIQUE,
            description TEXT
        )
        """
    )

    # Заполняем справочник уровнями по умолчанию (если ещё пуст).
    existing = conn.execute("SELECT COUNT(*) FROM security_levels").fetchone()[0]
    if existing == 0:
        conn.execute(
            """
            INSERT INTO security_levels (id, name, level, description) VALUES
                (1, 'public', 1, 'Публичный уровень доступа'),
                (2, 'internal', 2, 'Внутренний уровень доступа'),
                (3, 'confidential', 3, 'Конфиденциальный уровень доступа'),
                (4, 'top_secret', 4, 'Совершенно секретный уровень доступа')
            """
        )

    # Постоянные допуски пользователей.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS user_clearances (
            id INTEGER PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            security_level_id INTEGER NOT NULL REFERENCES security_levels(id),
            assigned_at INTEGER NOT NULL,
            assigned_by TEXT
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_user_clearances_user ON user_clearances(user_id)"
    )

    # Защищаемые объекты (файловое хранилище).
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS protected_objects (
            id TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL REFERENCES users(user_id),
            filename TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            mime_type TEXT,
            size INTEGER,
            security_level_id INTEGER NOT NULL REFERENCES security_levels(id),
            checksum TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER,
            deleted_at INTEGER
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_protected_objects_owner ON protected_objects(owner_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_protected_objects_level ON protected_objects(security_level_id)"
    )

    # Состояние безопасности сессий (HWM).
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS session_security_state (
            session_id TEXT PRIMARY KEY REFERENCES sessions(id),
            initial_level_id INTEGER NOT NULL REFERENCES security_levels(id),
            current_hwm_level_id INTEGER NOT NULL REFERENCES security_levels(id),
            updated_at INTEGER NOT NULL
        )
        """
    )

    # Журнал операций мандатного доступа.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS access_history (
            id INTEGER PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            session_id TEXT REFERENCES sessions(id),
            object_id TEXT REFERENCES protected_objects(id),
            operation TEXT NOT NULL,
            result TEXT NOT NULL,
            reason TEXT,
            previous_level_id INTEGER REFERENCES security_levels(id),
            new_level_id INTEGER REFERENCES security_levels(id),
            created_at INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_access_history_user ON access_history(user_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_access_history_session ON access_history(session_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_access_history_object ON access_history(object_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_access_history_created ON access_history(created_at)"
    )


def _migrate_integrity_levels(conn) -> None:
    """
    Таблицы и колонки для будущей поддержки модели целостности Biba.

    Метки целостности хранятся ОТДЕЛЬНО от меток конфиденциальности
    Белла-ЛаПадулы, чтобы не смешивать разные концепции безопасности.

    - integrity_levels: справочник уровней целостности (для Biba).
    - protected_objects.integrity_level_id: уровень целостности файла.
    - session_security_state.current_lwm_level_id: Low Water Mark сессии
      (аналог HWM для целостности — не понижается при записи).

    В текущем этапе таблицы создаются, но логика проверки целостности
    (No Read Down / No Write Up) ещё не реализуется.
    """
    # Справочник уровней целостности (Biba).
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS integrity_levels (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            level INTEGER NOT NULL UNIQUE,
            description TEXT
        )
        """
    )

    # Заполняем справочник уровнями по умолчанию (если ещё пуст).
    existing = conn.execute("SELECT COUNT(*) FROM integrity_levels").fetchone()[0]
    if existing == 0:
        conn.execute(
            """
            INSERT INTO integrity_levels (id, name, level, description) VALUES
                (1, 'untrusted', 1, 'Недоверенный уровень целостности'),
                (2, 'low', 2, 'Низкий уровень целостности'),
                (3, 'medium', 3, 'Средний уровень целостности'),
                (4, 'high', 4, 'Высокий уровень целостности'),
                (5, 'system', 5, 'Системный уровень целостности')
            """
        )

    # Добавляем колонку уровня целостности в protected_objects.
    # Это отдельная метка, не связанная с security_level_id (конфиденциальность).
    try:
        conn.execute(
            "ALTER TABLE protected_objects ADD COLUMN integrity_level_id INTEGER REFERENCES integrity_levels(id)"
        )
    except sqlite3.OperationalError:
        # Колонка уже существует — игнорируем (повторный запуск миграции).
        pass

    # Добавляем колонку Low Water Mark в session_security_state.
    # LWM — аналог HWM для модели целостности: при записи в объект с более
    # высоким уровнем целостности LWM повышается и не понижается.
    try:
        conn.execute(
            "ALTER TABLE session_security_state ADD COLUMN current_lwm_level_id INTEGER REFERENCES integrity_levels(id)"
        )
    except sqlite3.OperationalError:
        # Колонка уже существует — игнорируем.
        pass

    # Индексы для новых колонок.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_protected_objects_integrity ON protected_objects(integrity_level_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_session_security_state_lwm ON session_security_state(current_lwm_level_id)"
    )



def get_db_connection() -> sqlite3.Connection:
    """Создаёт подключение к базе данных SQLite."""
    conn = sqlite3.connect(DB_FILE, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA journal_mode = WAL").fetchone()
    return conn


def init_db() -> None:
    """Создаёт и обновляет схему. Повторный запуск не трогает уже записанных пользователей."""
    conn = get_db_connection()
    try:
        with conn:
            migrate(conn)
    finally:
        conn.close()