"""
Централизованный механизм мандатной проверки доступа.

Оркестрирует проверки в правильном порядке:
1. Аутентификация сессии (authorize — JWT + состояние сессии в SQLite)
2. Проверка Proof Key (verify_and_consume_proof — владение сессией)
3. Мандатная проверка (Bell-LaPadula: No Read Up / No Write Down + HWM)
4. Операция с файлом (file_storage — загрузка, скачивание, удаление и т.д.)

JWT и Proof Key подтвержают личность и владение сессией, но не предоставляют
право доступа к файлам. Право определяется мандатной моделью.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Optional

from mandatory_access import (
    MandatoryAccessService,
    AccessDecision,
    OPERATION_READ,
    OPERATION_WRITE,
    OPERATION_UPDATE,
    OPERATION_DELETE,
    OPERATION_DOWNLOAD,
    OPERATION_CHANGE_CLASSIFICATION,
    MandatoryAccessError,
)
from session_manager import (
    SessionError,
    authorize,
)
from proof_manager import (
    ProofError,
    verify_and_consume_proof,
    load_private_key,
    create_proof,
)
from file_storage import (
    FileStorageService,
    FileStorageError,
)
from secret_store import (
    SecretStore,
    SecretStoreError,
    load_refresh_secret,
    delete_refresh_secret,
    save_refresh_secret,
)


class MandatoryServiceError(Exception):
    """Ошибка централизованной проверки доступа."""

    def __init__(self, code: str, message: str, status_code: int = 403):
        self.code = code
        self.status_code = status_code
        super().__init__(message)


class MandatoryService:
    """
    Централизованный сервис проверки мандатного доступа к файлам.

    Все методы выполняют полную цепочку проверок перед операцией.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        store: SecretStore,
        signing_key: bytes,
        storage_root: Optional[str] = None,
    ):
        self.conn = conn
        self.store = store
        self.signing_key = signing_key
        self.mas = MandatoryAccessService(conn)
        self.fs = FileStorageService(conn, storage_root=storage_root)

    # ------------------------------------------------------------------
    # Внутренние вспомогательные методы
    # ------------------------------------------------------------------

    def _authorize_session(self, access_token: str, now: int | None = None) -> dict:
        """Проверяет JWT и состояние сессии. Возвращает данные сессии."""
        try:
            return authorize(self.conn, self.signing_key, access_token, now=now)
        except SessionError as exc:
            raise MandatoryServiceError(
                "session_invalid",
                f"Сессия недействительна: {exc.code}",
                status_code=401,
            ) from None

    def _verify_proof(
        self,
        session_id: str,
        proof: str,
        operation: str,
        now: int | None = None,
    ) -> None:
        """Проверяет Proof Key для операции с сессией."""
        # Получаем открытый ключ сессии из БД.
        row = self.conn.execute(
            """
            SELECT proof_public_key FROM sessions WHERE id = ?
            """,
            (session_id,),
        ).fetchone()
        if row is None or not row["proof_public_key"]:
            raise MandatoryServiceError(
                "proof_missing",
                "Proof Key сессии отсутствует",
                status_code=403,
            )

        expected_op = "access_refresh" if operation in (OPERATION_READ, OPERATION_DOWNLOAD) else "refresh_rotation"
        try:
            verify_and_consume_proof(
                conn=self.conn,
                public_key=row["proof_public_key"],
                proof=proof,
                expected_session_id=session_id,
                expected_operation=expected_op,
                now=now,
            )
        except ProofError as exc:
            raise MandatoryServiceError(
                f"proof_{exc.code}",
                f"Proof Key недействителен: {exc.code}",
                status_code=403,
            ) from None

    def _get_user_clearance(self, user_id: str) -> int:
        """Возвращает уровень допуска пользователя."""
        row = self.conn.execute(
            """
            SELECT security_level_id
            FROM user_clearances
            WHERE user_id = ?
            ORDER BY assigned_at DESC
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()
        if row is None:
            raise MandatoryServiceError(
                "no_clearance",
                "У пользователя не задан уровень допуска",
                status_code=403,
            )
        return row["security_level_id"]

    def _get_object_level(self, object_id: str) -> int:
        """Возвращает уровень конфиденциальности объекта."""
        row = self.conn.execute(
            """
            SELECT security_level_id
            FROM protected_objects
            WHERE id = ? AND deleted_at IS NULL
            """,
            (object_id,),
        ).fetchone()
        if row is None:
            raise MandatoryServiceError(
                "object_not_found",
                "Объект не найден или удалён",
                status_code=404,
            )
        return row["security_level_id"]

    def _log_access(
        self,
        user_id: str,
        session_id: str,
        object_id: Optional[str],
        operation: str,
        result: str,
        reason: Optional[str],
        prev_level: Optional[int],
        new_level: Optional[int],
        now: int,
    ) -> None:
        """Записывает в access_history и security_events."""
        self.mas._record_access_history(
            user_id, session_id, object_id, operation, result, reason,
            prev_level, new_level, now,
        )
        self.mas._record_security_event(
            f"mandatory_{operation.lower()}",
            result,
            user_id,
            session_id,
            object_id,
            reason or "",
            now,
        )

    # ------------------------------------------------------------------
    # Чтение / скачивание файла
    # ------------------------------------------------------------------

    def check_file_read(
        self,
        access_token: str,
        object_id: str,
        proof: str,
        now: int | None = None,
    ) -> tuple[AccessDecision, bytes]:
        """
        Полная проверка чтения файла.

        Цепочка:
        1. authorize() — валидация JWT и сессии
        2. verify_and_consume_proof() — Proof Key
        3. MandatoryAccess.check_access() — No Read Up + HWM повышение
        4. file_storage.download_file() — чтение физического файла + чексумма

        Возвращает (AccessDecision, содержимое_файла).
        """
        if now is None:
            now = int(time.time())

        # 1. Авторизация сессии.
        auth_result = self._authorize_session(access_token, now=now)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key.
        self._verify_proof(session_id, proof, OPERATION_READ, now=now)

        # 3. Мандатная проверка (No Read Up + HWM).
        object_level_id = self._get_object_level(object_id)
        decision = self.mas.check_access(
            user_id=user_id,
            session_id=session_id,
            operation=OPERATION_READ,
            object_id=object_id,
            object_level_id=object_level_id,
            now=now,
        )

        if not decision.allowed:
            self._log_access(
                user_id, session_id, object_id, OPERATION_READ,
                "denied", decision.reason,
                decision.session_hwm_level_id, decision.new_hwm_level_id, now,
            )
            raise MandatoryServiceError(
                "read_denied",
                decision.reason or "Чтение запрещено",
                status_code=403,
            )

        # 4. Чтение физического файла.
        try:
            data, file_info = self.fs.download_file(object_id)
        except FileStorageError as exc:
            self._log_access(
                user_id, session_id, object_id, OPERATION_READ,
                "error", exc.code,
                decision.session_hwm_level_id, decision.new_hwm_level_id, now,
            )
            raise MandatoryServiceError(
                "read_error",
                "Ошибка чтения файла",
                status_code=500,
            ) from None

        # 5. Успешное чтение — логируем.
        self._log_access(
            user_id, session_id, object_id, OPERATION_READ,
            "allowed", decision.reason,
            decision.session_hwm_level_id, decision.new_hwm_level_id, now,
        )

        return decision, data

    def check_file_download(
        self,
        access_token: str,
        object_id: str,
        proof: str,
        now: int | None = None,
    ) -> tuple[AccessDecision, bytes]:
        """Скачивание файла — та же цепочка, что и чтение."""
        return self.check_file_read(access_token, object_id, proof, now=now)

    # ------------------------------------------------------------------
    # Запись / обновление файла
    # ------------------------------------------------------------------

    def check_file_write(
        self,
        access_token: str,
        object_id: str,
        file_data: bytes,
        proof: str,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
        now: int | None = None,
    ) -> AccessDecision:
        """
        Полная проверка записи/создания файла.

        Цепочка:
        1. authorize() — валидация сессии
        2. verify_and_consume_proof() — Proof Key
        3. MandatoryAccess.check_access() — No Write Down (уровень объекта >= HWM)
        4. file_storage.upload_file() / update_metadata() — физическая запись

        Возвращает AccessDecision.
        """
        if now is None:
            now = int(time.time())

        # 1. Авторизация сессии.
        auth_result = self._authorize_session(access_token, now=now)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key.
        self._verify_proof(session_id, proof, OPERATION_WRITE, now=now)

        # 3. Проверяем, существует ли объект.
        existing = self.conn.execute(
            """
            SELECT id, security_level_id FROM protected_objects
            WHERE id = ? AND deleted_at IS NULL
            """,
            (object_id,),
        ).fetchone()

        if existing:
            # Обновление существующего файла.
            object_level_id = existing["security_level_id"]
        else:
            # Новый файл — уровень конфиденциальности берется из user_clearances
            # (пользователь не может создать файл выше своего допуска).
            user_clearance = self._get_user_clearance(user_id)
            object_level_id = user_clearance

        # 4. Мандатная проверка (No Write Down).
        decision = self.mas.check_access(
            user_id=user_id,
            session_id=session_id,
            operation=OPERATION_WRITE,
            object_id=object_id,
            object_level_id=object_level_id,
            now=now,
        )

        if not decision.allowed:
            self._log_access(
                user_id, session_id, object_id, OPERATION_WRITE,
                "denied", decision.reason,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "write_denied",
                decision.reason or "Запись запрещена",
                status_code=403,
            )

        # 5. Физическая операция.
        try:
            if existing:
                # Обновление существующего файла: метаданные + содержимое.
                self.fs.update_metadata(
                    object_id,
                    filename=filename,
                    mime_type=mime_type,
                    security_level_id=object_level_id,
                )
                self.fs.update_file_content(object_id, file_data)
            else:
                # Новый файл — владелец = текущий пользователь.
                # upload_file генерирует свой object_id, возвращаем его в решении.
                uploaded = self.fs.upload_file(
                    owner_id=user_id,
                    original_filename=filename or "unknown",
                    file_data=file_data,
                    mime_type=mime_type,
                    security_level_id=object_level_id,
                )
                # Пересоздаём решение с фактическим object_id.
                decision = AccessDecision(
                    allowed=decision.allowed,
                    operation=decision.operation,
                    user_id=decision.user_id,
                    session_id=decision.session_id,
                    object_level_id=uploaded.security_level_id,
                    user_clearance_level_id=decision.user_clearance_level_id,
                    session_hwm_level_id=decision.session_hwm_level_id,
                    new_hwm_level_id=decision.new_hwm_level_id,
                    reason=decision.reason,
                )
                # Логируем с правильным object_id.
                self._log_access(
                    user_id, session_id, uploaded.id, OPERATION_WRITE,
                    "allowed", decision.reason,
                    decision.session_hwm_level_id, None, now,
                )
                return decision
        except FileStorageError as exc:
            self._log_access(
                user_id, session_id, object_id, OPERATION_WRITE,
                "error", exc.code,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "write_error",
                "Ошибка записи файла",
                status_code=500,
            ) from None

        # 6. Успешная запись — логируем.
        self._log_access(
            user_id, session_id, object_id, OPERATION_WRITE,
            "allowed", decision.reason,
            decision.session_hwm_level_id, None, now,
        )

        return decision

    def check_file_update(
        self,
        access_token: str,
        object_id: str,
        file_data: bytes,
        proof: str,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
        now: int | None = None,
    ) -> AccessDecision:
        """Обновление файла — та же цепочка, что и запись."""
        return self.check_file_write(
            access_token, object_id, file_data, proof,
            filename=filename, mime_type=mime_type, now=now,
        )

    # ------------------------------------------------------------------
    # Удаление файла
    # ------------------------------------------------------------------

    def check_file_delete(
        self,
        access_token: str,
        object_id: str,
        proof: str,
        now: int | None = None,
    ) -> AccessDecision:
        """
        Полная проверка удаления файла.

        Цепочка:
        1. authorize() — валидация сессии
        2. verify_and_consume_proof() — Proof Key
        3. MandatoryAccess.check_access() — уровень объекта <= HWM
        4. file_storage.delete_file() — физическое удаление + пометка в БД
        """
        if now is None:
            now = int(time.time())

        # 1. Авторизация сессии.
        auth_result = self._authorize_session(access_token, now=now)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key.
        self._verify_proof(session_id, proof, OPERATION_DELETE, now=now)

        # 3. Проверяем существование объекта.
        object_level_id = self._get_object_level(object_id)

        # 4. Мандатная проверка.
        decision = self.mas.check_access(
            user_id=user_id,
            session_id=session_id,
            operation=OPERATION_DELETE,
            object_id=object_id,
            object_level_id=object_level_id,
            now=now,
        )

        if not decision.allowed:
            self._log_access(
                user_id, session_id, object_id, OPERATION_DELETE,
                "denied", decision.reason,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "delete_denied",
                decision.reason or "Удаление запрещено",
                status_code=403,
            )

        # 5. Проверка на владельца — только владелец может удалять.
        file_info = self.fs.get_file_info(object_id)
        if file_info.owner_id != user_id:
            self._log_access(
                user_id, session_id, object_id, OPERATION_DELETE,
                "denied", "Пользователь не является владельцем файла",
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "not_owner",
                "Только владелец может удалять файл",
                status_code=403,
            )

        # 6. Физическое удаление.
        try:
            self.fs.delete_file(object_id)
        except FileStorageError as exc:
            self._log_access(
                user_id, session_id, object_id, OPERATION_DELETE,
                "error", exc.code,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "delete_error",
                "Ошибка удаления файла",
                status_code=500,
            ) from None

        # 7. Успешное удаление — логируем.
        self._log_access(
            user_id, session_id, object_id, OPERATION_DELETE,
            "allowed", decision.reason,
            decision.session_hwm_level_id, None, now,
        )

        return decision

    # ------------------------------------------------------------------
    # Изменение классификации
    # ------------------------------------------------------------------

    def check_file_change_classification(
        self,
        access_token: str,
        object_id: str,
        new_security_level_id: int,
        proof: str,
        now: int | None = None,
    ) -> AccessDecision:
        """
        Изменение уровня конфиденциальности файла.

        Ограничения:
        - Только владелец или администратор может менять классификацию.
        - Нельзя понижать уровень для обхода ограничений (новый >= текущий).
        - Пользователь не может установить уровень выше своего допуска.
        """
        if now is None:
            now = int(time.time())

        # 1. Авторизация сессии.
        auth_result = self._authorize_session(access_token, now=now)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key.
        self._verify_proof(session_id, proof, OPERATION_CHANGE_CLASSIFICATION, now=now)

        # 3. Проверяем существование объекта и владение.
        file_info = self.fs.get_file_info(object_id)
        if file_info.owner_id != user_id:
            raise MandatoryServiceError(
                "not_owner",
                "Только владелец может менять классификацию файла",
                status_code=403,
            )

        current_level = file_info.security_level_id

        # 4. Нельзя понижать уровень (обход ограничений).
        from mandatory_levels import compare_security_levels
        if compare_security_levels(new_security_level_id, current_level) < 0:
            raise MandatoryServiceError(
                "classification_downgrade",
                "Нельзя понизить уровень конфиденциальности файла",
                status_code=403,
            )

        # 5. Пользователь не может установить уровень выше своего допуска.
        user_clearance = self._get_user_clearance(user_id)
        if compare_security_levels(new_security_level_id, user_clearance) > 0:
            raise MandatoryServiceError(
                "clearance_exceeded",
                "Уровень файла превышает допуск пользователя",
                status_code=403,
            )

        # 6. Мандатная проверка записи (No Write Down — HWM >= новый уровень).
        decision = self.mas.check_access(
            user_id=user_id,
            session_id=session_id,
            operation=OPERATION_WRITE,
            object_id=object_id,
            object_level_id=new_security_level_id,
            now=now,
        )

        if not decision.allowed:
            self._log_access(
                user_id, session_id, object_id, OPERATION_CHANGE_CLASSIFICATION,
                "denied", decision.reason,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "classification_denied",
                decision.reason or "Изменение классификации запрещено",
                status_code=403,
            )

        # 7. Изменяем классификацию.
        try:
            self.fs.change_classification(object_id, new_security_level_id)
        except FileStorageError as exc:
            self._log_access(
                user_id, session_id, object_id, OPERATION_CHANGE_CLASSIFICATION,
                "error", exc.code,
                decision.session_hwm_level_id, None, now,
            )
            raise MandatoryServiceError(
                "classification_error",
                "Ошибка изменения классификации",
                status_code=500,
            ) from None

        # 8. Успешное изменение — логируем.
        self._log_access(
            user_id, session_id, object_id, OPERATION_CHANGE_CLASSIFICATION,
            "allowed", f"Классификация изменена с {current_level} на {new_security_level_id}",
            decision.session_hwm_level_id, None, now,
        )

        return decision

    # ------------------------------------------------------------------
    # Список файлов (чтение метаданных)
    # ------------------------------------------------------------------

    def check_file_list(
        self,
        access_token: str,
        now: int | None = None,
    ) -> tuple[AccessDecision, list]:
        """
        Получение списка файлов пользователя.

        Проверяет сессию и Proof Key, возвращает файлы пользователя
        с уровнем <= его допуска.
        """
        if now is None:
            now = int(time.time())

        # 1. Авторизация сессии.
        auth_result = self._authorize_session(access_token, now=now)
        user_id = auth_result["user_id"]
        session_id = auth_result["session_id"]

        # 2. Proof Key.
        self._verify_proof(session_id, proof="", operation=OPERATION_READ, now=now)

        # 3. Получаем допуск пользователя.
        user_clearance = self._get_user_clearance(user_id)

        # 4. Список файлов пользователя с уровнем <= допуска.
        files = self.fs.list_files(owner_id=user_id, include_deleted=False)

        # Фильтруем по допуску (No Read Up для списка).
        from mandatory_levels import is_security_level_at_least
        accessible = [
            f for f in files
            if is_security_level_at_least(user_clearance, f.security_level_id)
        ]

        decision = AccessDecision(
            allowed=True,
            operation="LIST",
            user_id=user_id,
            session_id=session_id,
            object_level_id=user_clearance,
            user_clearance_level_id=user_clearance,
            session_hwm_level_id=user_clearance,
            new_hwm_level_id=None,
            reason=f"Доступно {len(accessible)} файлов",
        )

        self._log_access(
            user_id, session_id, None, "LIST",
            "allowed", decision.reason,
            user_clearance, None, now,
        )

        return decision, accessible

    # ------------------------------------------------------------------
    # Состояние безопасности сессии
    # ------------------------------------------------------------------

    def get_session_security_state(self, session_id: str) -> Optional[dict]:
        """Возвращает текущее состояние HWM сессии."""
        return self.mas.get_session_security_state(session_id)
