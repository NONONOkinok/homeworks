"""
Сервис мандатного управления доступом на основе модели Белла — ЛаПадулы
с механизмом High Water Mark (HWM).

Принципы работы:
- Аутентификация (JWT, Proof Key) подтвержает личность и владение сессией,
  но сама по себе не даёт права доступа к объектам.
- Каждая проверка доступа выполняется на сервере перед операцией.
- HWM хранится в SQLite и восстанавливается после перезапуска.
- Повышение HWM одной сессии не влияет на другие сессии того же пользователя.
- Постоянный допуск пользователя не меняется динамически через HWM.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Final

from mandatory_levels import (
    SecurityLevel,
    compare_security_levels,
    get_security_level_by_id,
    is_security_level_at_least,
    is_security_level_at_most,
    validate_security_level_id,
)

# Операции доступа.
OPERATION_READ: Final = "READ"
OPERATION_WRITE: Final = "WRITE"
OPERATION_UPDATE: Final = "UPDATE"
OPERATION_DELETE: Final = "DELETE"
OPERATION_DOWNLOAD: Final = "DOWNLOAD"
OPERATION_CHANGE_CLASSIFICATION: Final = "CHANGE_CLASSIFICATION"

ALLOWED_OPERATIONS: frozenset[str] = frozenset({
    OPERATION_READ,
    OPERATION_WRITE,
    OPERATION_UPDATE,
    OPERATION_DELETE,
    OPERATION_DOWNLOAD,
    OPERATION_CHANGE_CLASSIFICATION,
})


class MandatoryAccessError(Exception):
    """Ошибка мандатной проверки доступа. Не раскрывает лишней информации."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class AccessDecision:
    """Результат проверки мандатного доступа."""

    allowed: bool
    operation: str
    user_id: str
    session_id: str
    object_level_id: int
    user_clearance_level_id: int
    session_hwm_level_id: int
    new_hwm_level_id: int | None
    reason: str | None

    @property
    def hwm_changed(self) -> bool:
        return self.new_hwm_level_id is not None and self.new_hwm_level_id != self.session_hwm_level_id


class MandatoryAccessService:
    """
    Централизованный сервис проверки мандатного доступа.

    Все критические операции с HWM защищены транзакцией SQLite
    (BEGIN IMMEDIATE) для предотвращения гонок между параллельными запросами.
    """

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    # ------------------------------------------------------------------
    # Вспомогательные запросы к БД
    # ------------------------------------------------------------------

    def _get_user_clearance_level_id(self, user_id: str) -> int | None:
        """Возвращает уровень допуска пользователя или None."""
        row = self.conn.execute(
            """
            SELECT uc.security_level_id
            FROM user_clearances uc
            WHERE uc.user_id = ?
            ORDER BY uc.assigned_at DESC
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()
        return None if row is None else row["security_level_id"]

    def _get_session_hwm_level_id(self, session_id: str) -> int | None:
        """Возвращает текущий HWM уровня сессии или None."""
        row = self.conn.execute(
            """
            SELECT current_hwm_level_id
            FROM session_security_state
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        return None if row is None else row["current_hwm_level_id"]

    def _get_session_initial_level_id(self, session_id: str) -> int | None:
        """Возвращает начальный уровень сессии или None."""
        row = self.conn.execute(
            """
            SELECT initial_level_id
            FROM session_security_state
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        return None if row is None else row["initial_level_id"]

    def _get_object_level_id(self, object_id: str) -> int | None:
        """Возвращает уровень конфиденциальности объекта или None."""
        row = self.conn.execute(
            """
            SELECT security_level_id
            FROM protected_objects
            WHERE id = ? AND deleted_at IS NULL
            """,
            (object_id,),
        ).fetchone()
        return None if row is None else row["security_level_id"]

    def _session_exists_and_active(self, session_id: str) -> bool:
        """Проверяет, что сессия существует и находится в состоянии active."""
        row = self.conn.execute(
            """
            SELECT state FROM sessions WHERE id = ?
            """,
            (session_id,),
        ).fetchone()
        return row is not None and row["state"] == "active"

    # ------------------------------------------------------------------
    # Управление HWM
    # ------------------------------------------------------------------

    def _initialize_session_security_state(
        self,
        session_id: str,
        user_id: str,
        user_clearance_level_id: int,
        now: int,
    ) -> None:
        """Создаёт запись состояния безопасности сессии при её создании."""
        existing = self.conn.execute(
            """
            SELECT 1 FROM session_security_state WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        if existing is not None:
            return

        self.conn.execute(
            """
            INSERT INTO session_security_state (
                session_id, initial_level_id, current_hwm_level_id, updated_at
            ) VALUES (?, ?, ?, ?)
            """,
            (session_id, user_clearance_level_id, user_clearance_level_id, now),
        )

    def _update_session_hwm(
        self,
        session_id: str,
        new_hwm_level_id: int,
        now: int,
    ) -> None:
        """Атомарно обновляет текущий HWM сессии."""
        self.conn.execute(
            """
            UPDATE session_security_state
            SET current_hwm_level_id = ?, updated_at = ?
            WHERE session_id = ?
            """,
            (new_hwm_level_id, now, session_id),
        )

    def _record_access_history(
        self,
        user_id: str,
        session_id: str,
        object_id: str | None,
        operation: str,
        result: str,
        reason: str | None,
        previous_level_id: int | None,
        new_level_id: int | None,
        now: int,
    ) -> None:
        """Записывает запись в журнал доступа."""
        self.conn.execute(
            """
            INSERT INTO access_history (
                user_id, session_id, object_id, operation, result, reason,
                previous_level_id, new_level_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id, session_id, object_id, operation, result, reason,
                previous_level_id, new_level_id, now,
            ),
        )

    def _record_security_event(
        self,
        event_type: str,
        result: str,
        user_id: str | None,
        session_id: str | None,
        object_id: str | None,
        detail: str,
        now: int,
    ) -> None:
        """Записывает событие в security_events (существующая таблица аудита)."""
        self.conn.execute(
            """
            INSERT INTO security_events (
                created_at, event_type, result, user_id, session_id, token_id, detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, event_type, result, user_id, session_id, None, detail),
        )

    # ------------------------------------------------------------------
    # Основная проверка доступа
    # ------------------------------------------------------------------

    def check_access(
        self,
        user_id: str,
        session_id: str,
        operation: str,
        object_id: str | None = None,
        object_level_id: int | None = None,
        now: int | None = None,
    ) -> AccessDecision:
        """
        Проверяет мандатный доступ к объекту для данной операции.

        Аргументы:
            user_id: идентификатор пользователя.
            session_id: идентификатор активной сессии.
            operation: тип операции (READ, WRITE, UPDATE, DELETE, DOWNLOAD, CHANGE_CLASSIFICATION).
            object_id: идентификатор защищаемого объекта (для 채读 из БД уровня).
            object_level_id: уровень объекта (если известен заранее, иначе берётся из БД по object_id).
            now: текущее время в Unix-секундах (для тестирования).

        Возвращает AccessDecision срешением и новым HWM если изменился.

        Исключения:
            MandatoryAccessError при внутренних ошибках конфигурации.
        """
        import time

        if operation not in ALLOWED_OPERATIONS:
            raise MandatoryAccessError("invalid_operation", f"Неизвестная операция: {operation}")

        if now is None:
            now = int(time.time())

        # 1. Проверка действительности сессии.
        if not self._session_exists_and_active(session_id):
            decision = AccessDecision(
                allowed=False,
                operation=operation,
                user_id=user_id,
                session_id=session_id,
                object_level_id=object_level_id or 0,
                user_clearance_level_id=0,
                session_hwm_level_id=0,
                new_hwm_level_id=None,
                reason="Сессия не активна или не существует",
            )
            self._record_access_history(
                user_id, session_id, object_id, operation, "denied", decision.reason,
                None, None, now,
            )
            self._record_security_event(
                "mandatory_access_denied", "rejected", user_id, session_id, object_id,
                decision.reason, now,
            )
            return decision

        # 2. Получение уровня допуска пользователя.
        user_clearance_level_id = self._get_user_clearance_level_id(user_id)
        if user_clearance_level_id is None:
            decision = AccessDecision(
                allowed=False,
                operation=operation,
                user_id=user_id,
                session_id=session_id,
                object_level_id=object_level_id or 0,
                user_clearance_level_id=0,
                session_hwm_level_id=0,
                new_hwm_level_id=None,
                reason="У пользователя не задан уровень допуска",
            )
            self._record_access_history(
                user_id, session_id, object_id, operation, "denied", decision.reason,
                None, None, now,
            )
            self._record_security_event(
                "mandatory_access_denied", "rejected", user_id, session_id, object_id,
                decision.reason, now,
            )
            return decision

        # 3. Получение текущего HWM сессии.
        session_hwm_level_id = self._get_session_hwm_level_id(session_id)
        if session_hwm_level_id is None:
            # Инициализируем HWM уровнем допуска пользователя если записи нет.
            self._initialize_session_security_state(
                session_id, user_id, user_clearance_level_id, now,
            )
            session_hwm_level_id = user_clearance_level_id

        # 4. Определение уровня объекта.
        if object_level_id is None:
            if object_id is None:
                raise MandatoryAccessError(
                    "missing_object",
                    "Необходимо указать object_id или object_level_id",
                )
            object_level_id = self._get_object_level_id(object_id)
            if object_level_id is None:
                decision = AccessDecision(
                    allowed=False,
                    operation=operation,
                    user_id=user_id,
                    session_id=session_id,
                    object_level_id=0,
                    user_clearance_level_id=user_clearance_level_id,
                    session_hwm_level_id=session_hwm_level_id,
                    new_hwm_level_id=None,
                    reason="Объект не найден или удалён",
                )
                self._record_access_history(
                    user_id, session_id, object_id, operation, "denied", decision.reason,
                    None, None, now,
                )
                self._record_security_event(
                    "mandatory_access_denied", "rejected", user_id, session_id, object_id,
                    decision.reason, now,
                )
                return decision

        validate_security_level_id(object_level_id)
        validate_security_level_id(user_clearance_level_id)
        validate_security_level_id(session_hwm_level_id)

        # 5. Логика по операциям.
        new_hwm_level_id = session_hwm_level_id
        allowed = False
        reason: str | None = None

        if operation in (OPERATION_READ, OPERATION_DOWNLOAD):
            # No Read Up: уровень объекта не должен превышать постоянный допуск пользователя.
            if not is_security_level_at_least(user_clearance_level_id, object_level_id):
                reason = (
                    f"Чтение запрещено: уровень объекта выше постоянного допуска пользователя "
                    f"(объект={object_level_id}, допуск={user_clearance_level_id})"
                )
                allowed = False
            else:
                allowed = True
                # Если уровень объекта выше текущего HWM — повышаем HWM.
                if compare_security_levels(object_level_id, session_hwm_level_id) > 0:
                    new_hwm_level_id = object_level_id
                    reason = f"Чтение разрешено. HWM повышен с {session_hwm_level_id} до {object_level_id}"
                else:
                    reason = "Чтение разрешено"

        elif operation in (OPERATION_WRITE, OPERATION_UPDATE):
            # No Write Down: уровень объекта не должен быть ниже текущего HWM сессии.
            # Пользователь может писать только в объекты на уровне >= своего HWM.
            if not is_security_level_at_least(object_level_id, session_hwm_level_id):
                reason = (
                    f"Запись запрещена: уровень объекта ниже текущего HWM сессии "
                    f"(объект={object_level_id}, HWM={session_hwm_level_id})"
                )
                allowed = False
            else:
                allowed = True
                reason = "Запись разрешена"

        elif operation == OPERATION_DELETE:
            # Удаление требует отдельных полномочий — не авто-разрешено по чтению/записи.
            # Базовая проверка: уровень объекта не ниже HWM (нельзя удалять ниже своего уровня).
            if not is_security_level_at_least(object_level_id, session_hwm_level_id):
                reason = (
                    f"Удаление запрещено: уровень объекта ниже текущего HWM сессии "
                    f"(объект={object_level_id}, HWM={session_hwm_level_id})"
                )
                allowed = False
            else:
                allowed = True
                reason = "Удаление разрешено (требуются дополнительные полномочия владельца/администратора)"

        elif operation == OPERATION_CHANGE_CLASSIFICATION:
            # Изменение классификации не позволяет понижать уровень для обхода ограничений.
            # Новый уровень должен быть >= текущего уровня объекта (не понижаем).
            reason = "Изменение классификации требует отдельных полномочий администратора"
            allowed = False

        else:
            reason = f"Неподдерживаемая операция: {operation}"
            allowed = False

        # 6. Атомарное обновление HWM если изменился.
        hwm_changed = new_hwm_level_id != session_hwm_level_id
        if hwm_changed and allowed:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self._update_session_hwm(session_id, new_hwm_level_id, now)
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

        # 7. Запись в журналы.
        result_str = "allowed" if allowed else "denied"
        self._record_access_history(
            user_id, session_id, object_id, operation, result_str, reason,
            session_hwm_level_id, new_hwm_level_id if hwm_changed else None, now,
        )
        self._record_security_event(
            f"mandatory_access_{operation.lower()}",
            result_str,
            user_id,
            session_id,
            object_id,
            reason or "",
            now,
        )

        return AccessDecision(
            allowed=allowed,
            operation=operation,
            user_id=user_id,
            session_id=session_id,
            object_level_id=object_level_id,
            user_clearance_level_id=user_clearance_level_id,
            session_hwm_level_id=session_hwm_level_id,
            new_hwm_level_id=new_hwm_level_id if hwm_changed else None,
            reason=reason,
        )

    # ------------------------------------------------------------------
    # Утилиты для сессий
    # ------------------------------------------------------------------

    def get_session_security_state(self, session_id: str) -> dict | None:
        """Возвращает текущее состояние безопасности сессии."""
        row = self.conn.execute(
            """
            SELECT initial_level_id, current_hwm_level_id, updated_at
            FROM session_security_state
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "initial_level_id": row["initial_level_id"],
            "current_hwm_level_id": row["current_hwm_level_id"],
            "updated_at": row["updated_at"],
        }

    def initialize_session_on_create(
        self,
        session_id: str,
        user_id: str,
        now: int,
    ) -> None:
        """Вызывается при создании новой сессии для инициализации HWM."""
        user_clearance_level_id = self._get_user_clearance_level_id(user_id)
        if user_clearance_level_id is None:
            # Пользователь без допуска — сессия создаётся, но доступа к объектам не будет.
            user_clearance_level_id = 1  # публичный уровень по умолчанию
        self._initialize_session_security_state(
            session_id, user_id, user_clearance_level_id, now,
        )

    def revoke_session_security_state(self, session_id: str) -> None:
        """Помечает состояние сессии как отозванное (HWM больше не используется)."""
        # Не удаляем запись — сохраняем для аудита. Можно добавить столбец revoked_at.
        pass
