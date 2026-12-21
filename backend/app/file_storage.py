"""
Сервис файловое хранилище.

Физические файлы хранятся на диске под уникальными UUID-именами.
Метаданные хранятся в таблице protected_objects SQLite.
Пользовательское имя файла никогда не используется в пути хранения —
защита от обхода директорий (path traversal).

Все операции проходят через этот сервис, прямое обращение к физическим
файлам в обход API невозможно.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from typing import Optional

from mandatory_levels import get_security_level_by_id, validate_security_level_id


@dataclass(frozen=True)
class FileObject:
    """Информация о файле из хранилища."""

    id: str
    owner_id: str
    filename: str
    storage_path: str
    mime_type: Optional[str]
    size: int
    security_level_id: int
    checksum: Optional[str]
    created_at: int
    updated_at: Optional[int]
    deleted_at: Optional[int]


class FileStorageError(Exception):
    """Ошибка файловое хранилище."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


# Имя переменной окружения для настройки пути к хранилищу.
STORAGE_PATH_ENV = "STORAGE_PATH"

# Путь по умолчанию относительно backend/app.
DEFAULT_STORAGE_RELATIVE = "storage"


def _resolve_storage_path() -> str:
    """Возвращает абсолютный путь к корню хранилища."""
    env_path = os.environ.get(STORAGE_PATH_ENV)
    if env_path:
        return os.path.abspath(env_path)

    # По умолчанию — директория storage рядом с backend/app.
    app_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.join(app_dir, DEFAULT_STORAGE_RELATIVE))


def _ensure_storage_dir(storage_root: str) -> None:
    """Создаёт корневую директорию хранилища если не существует."""
    os.makedirs(storage_root, exist_ok=True)


def _storage_file_path(storage_root: str, object_id: str) -> str:
    """Возвращает путь к физическому файлу объекта.

    object_id — UUID, сгенерированный сервисом, пользователь не может
    повлиять на это имя — защита от path traversal.
    """
    # Используем первые 2 символа UUID для шардирования по поддиректориям,
    # чтобы избежать слишком большого числа файлов в одной папке.
    shard = object_id[:2]
    dir_path = os.path.join(storage_root, shard)
    os.makedirs(dir_path, exist_ok=True)
    return os.path.join(dir_path, f"{object_id}.bin")


def _validate_object_id(object_id: str) -> None:
    """Проверяет формат object_id (UUID)."""
    try:
        uuid.UUID(object_id)
    except (ValueError, AttributeError):
        raise FileStorageError("invalid_object_id", f"Некорректный идентификатор объекта: {object_id}")


def _compute_checksum(data: bytes) -> str:
    """Вычисляет SHA-256 контрольную сумму данных."""
    return hashlib.sha256(data).hexdigest()


def _atomic_write(target_path: str, data: bytes) -> None:
    """Атомарная запись файла через временный файл + rename."""
    target_dir = os.path.dirname(target_path)
    fd, tmp_path = tempfile.mkstemp(dir=target_dir, prefix=".tmp_")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


class FileStorageService:
    """
    Сервис файловое хранилище.

    Все операции с файлами проходят через этот сервис. Физические файлы
    хранятся на диске, метаданные — в SQLite.
    """

    def __init__(self, conn, storage_root: Optional[str] = None):
        self.conn = conn
        self.storage_root = storage_root or _resolve_storage_path()
        _ensure_storage_dir(self.storage_root)

    # ------------------------------------------------------------------
    # Загрузка файла
    # ------------------------------------------------------------------

    def upload_file(
        self,
        owner_id: str,
        original_filename: str,
        file_data: bytes,
        mime_type: Optional[str] = None,
        security_level_id: int = 1,
    ) -> FileObject:
        """
        Загружает файл в хранилище.

        Аргументы:
            owner_id: идентификатор владельца (user_id).
            original_filename: исходное имя файла (только метаданные, не используется в пути).
            file_data: содержимое файла.
            mime_type: MIME-тип файла.
            security_level_id: уровень конфиденциальности (по умолчанию public=1).

        Возвращает FileObject с метаданными.
        """
        import time

        validate_security_level_id(security_level_id)

        if not file_data:
            raise FileStorageError("empty_file", "Файл не может быть пустым")

        # Sanitize original filename — убрать опасные символы, оставить только базовое имя.
        safe_filename = os.path.basename(original_filename or "unknown")
        if not safe_filename:
            safe_filename = "unknown"

        object_id = str(uuid.uuid4())
        checksum = _compute_checksum(file_data)
        now = int(time.time())

        # Атомарная запись физического файла.
        target_path = _storage_file_path(self.storage_root, object_id)
        _atomic_write(target_path, file_data)

        # Запись метаданных в БД.
        self.conn.execute(
            """
            INSERT INTO protected_objects (
                id, owner_id, filename, storage_path, mime_type, size,
                security_level_id, checksum, created_at, updated_at, deleted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                object_id,
                owner_id,
                safe_filename,
                target_path,
                mime_type,
                len(file_data),
                security_level_id,
                checksum,
                now,
                now,
            ),
        )
        self.conn.commit()

        return self.get_file_info(object_id)

    # ------------------------------------------------------------------
    # Информация о файле
    # ------------------------------------------------------------------

    def get_file_info(self, object_id: str) -> FileObject:
        """Возвращает метаданные файла. Не проверяет права доступа."""
        _validate_object_id(object_id)

        row = self.conn.execute(
            """
            SELECT id, owner_id, filename, storage_path, mime_type, size,
                   security_level_id, checksum, created_at, updated_at, deleted_at
            FROM protected_objects
            WHERE id = ?
            """,
            (object_id,),
        ).fetchone()

        if row is None:
            raise FileStorageError("not_found", f"Файл не найден: {object_id}")

        if row["deleted_at"] is not None:
            raise FileStorageError("deleted", f"Файл удалён: {object_id}")

        return FileObject(
            id=row["id"],
            owner_id=row["owner_id"],
            filename=row["filename"],
            storage_path=row["storage_path"],
            mime_type=row["mime_type"],
            size=row["size"],
            security_level_id=row["security_level_id"],
            checksum=row["checksum"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            deleted_at=row["deleted_at"],
        )

    # ------------------------------------------------------------------
    # Список файлов
    # ------------------------------------------------------------------

    def list_files(
        self,
        owner_id: Optional[str] = None,
        security_level_id: Optional[int] = None,
        include_deleted: bool = False,
    ) -> list[FileObject]:
        """Возвращает список файлов с возможной фильтрацией."""
        if security_level_id is not None:
            validate_security_level_id(security_level_id)

        query = """
            SELECT id, owner_id, filename, storage_path, mime_type, size,
                   security_level_id, checksum, created_at, updated_at, deleted_at
            FROM protected_objects
            WHERE 1=1
        """
        params: list = []

        if not include_deleted:
            query += " AND deleted_at IS NULL"

        if owner_id is not None:
            query += " AND owner_id = ?"
            params.append(owner_id)

        if security_level_id is not None:
            query += " AND security_level_id = ?"
            params.append(security_level_id)

        query += " ORDER BY created_at DESC"

        rows = self.conn.execute(query, params).fetchall()
        return [
            FileObject(
                id=r["id"],
                owner_id=r["owner_id"],
                filename=r["filename"],
                storage_path=r["storage_path"],
                mime_type=r["mime_type"],
                size=r["size"],
                security_level_id=r["security_level_id"],
                checksum=r["checksum"],
                created_at=r["created_at"],
                updated_at=r["updated_at"],
                deleted_at=r["deleted_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Скачивание файла
    # ------------------------------------------------------------------

    def download_file(self, object_id: str) -> tuple[bytes, FileObject]:
        """
        Скачивает файл.

        Возвращает (содержимое, метаданные).
        Проверяет контрольную сумму перед возвратом.
        """
        _validate_object_id(object_id)

        file_info = self.get_file_info(object_id)

        # Проверяем, что физический файл существует.
        if not os.path.exists(file_info.storage_path):
            raise FileStorageError("file_missing", f"Физический файл не найден: {object_id}")

        # Проверяем, что путь файла находится внутри корня хранилища
        # (защита от подмены storage_path в БД).
        abs_storage_root = os.path.abspath(self.storage_root)
        abs_file_path = os.path.abspath(file_info.storage_path)
        if not abs_file_path.startswith(abs_storage_root + os.sep) and abs_file_path != abs_storage_root:
            raise FileStorageError("invalid_path", f"Недопустимый путь хранения файла: {object_id}")

        with open(file_info.storage_path, "rb") as f:
            data = f.read()

        # Проверка целостности по контрольной сумме.
        if file_info.checksum:
            actual_checksum = _compute_checksum(data)
            if actual_checksum != file_info.checksum:
                raise FileStorageError(
                    "checksum_mismatch",
                    f"Контрольная сумма файла не совпадает: {object_id}",
                )

        return data, file_info

    # ------------------------------------------------------------------
    # Обновление метаданных
    # ------------------------------------------------------------------

    def update_metadata(
        self,
        object_id: str,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
        security_level_id: Optional[int] = None,
    ) -> FileObject:
        """Обновляет метаданные файла."""
        import time

        _validate_object_id(object_id)

        if security_level_id is not None:
            validate_security_level_id(security_level_id)

        now = int(time.time())

        # Проверяем, что файл существует и не удалён.
        self.get_file_info(object_id)

        updates: list[str] = []
        params: list = []

        if filename is not None:
            safe_filename = os.path.basename(filename or "unknown")
            if not safe_filename:
                safe_filename = "unknown"
            updates.append("filename = ?")
            params.append(safe_filename)

        if mime_type is not None:
            updates.append("mime_type = ?")
            params.append(mime_type)

        if security_level_id is not None:
            updates.append("security_level_id = ?")
            params.append(security_level_id)

        if updates:
            updates.append("updated_at = ?")
            params.append(now)
            params.append(object_id)

            query = f"UPDATE protected_objects SET {', '.join(updates)} WHERE id = ?"
            self.conn.execute(query, params)
            self.conn.commit()

        return self.get_file_info(object_id)

    def update_file_content(
        self,
        object_id: str,
        file_data: bytes,
    ) -> FileObject:
        """
        Перезаписывает содержимое существующего файла.

        Обновляет размер и контрольную сумму в метаданных.
        """
        import time
        import hashlib

        _validate_object_id(object_id)

        if not file_data:
            raise FileStorageError("empty_file", "Файл не может быть пустым")

        file_info = self.get_file_info(object_id)

        # Проверяем путь storage_path (защита от подмены в БД).
        abs_storage_root = os.path.abspath(self.storage_root)
        abs_file_path = os.path.abspath(file_info.storage_path)
        if not abs_file_path.startswith(abs_storage_root + os.sep) and abs_file_path != abs_storage_root:
            raise FileStorageError("invalid_path", f"Недопустимый путь хранения файла: {object_id}")

        # Атомарная запись.
        _atomic_write(file_info.storage_path, file_data)

        # Обновляем метаданные.
        now = int(time.time())
        checksum = _compute_checksum(file_data)
        self.conn.execute(
            """
            UPDATE protected_objects
            SET size = ?, checksum = ?, updated_at = ?
            WHERE id = ?
            """,
            (len(file_data), checksum, now, object_id),
        )
        self.conn.commit()

        return self.get_file_info(object_id)

    # ------------------------------------------------------------------
    # Изменение уровня конфиденциальности
    # ------------------------------------------------------------------

    def change_classification(
        self,
        object_id: str,
        new_security_level_id: int,
    ) -> FileObject:
        """Изменяет уровень конфиденциальности файла."""
        validate_security_level_id(new_security_level_id)
        return self.update_metadata(object_id, security_level_id=new_security_level_id)

    # ------------------------------------------------------------------
    # Удаление файла
    # ------------------------------------------------------------------

    def delete_file(self, object_id: str) -> None:
        """
        Безопасно удаляет файл.

        Помечает запись как удалённую (deleted_at) и удаляет физический файл.
        """
        _validate_object_id(object_id)

        file_info = self.get_file_info(object_id)

        # Удаляем физический файл если существует.
        if os.path.exists(file_info.storage_path):
            try:
                os.unlink(file_info.storage_path)
            except OSError:
                # Если не удалось удалить физический файл, всё равно помечаем
                # запись как удалённую — данные недоступны через API.
                pass

            # Пытаемся удалить пустую поддиректорию шарда.
            shard_dir = os.path.dirname(file_info.storage_path)
            try:
                if os.path.isdir(shard_dir) and not os.listdir(shard_dir):
                    os.rmdir(shard_dir)
            except OSError:
                pass

        import time
        now = int(time.time())
        self.conn.execute(
            """
            UPDATE protected_objects
            SET deleted_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, now, object_id),
        )
        self.conn.commit()

    # ------------------------------------------------------------------
    # Проверка целостности
    # ------------------------------------------------------------------

    def verify_checksum(self, object_id: str) -> bool:
        """Проверяет контрольную сумму файла. Возвращает True если совпадает."""
        try:
            self.download_file(object_id)
            return True
        except FileStorageError:
            return False

    # ------------------------------------------------------------------
    # Утилиты
    # ------------------------------------------------------------------

    def get_storage_stats(self) -> dict:
        """Возвращает статистику хранилища."""
        total_files = self.conn.execute(
            "SELECT COUNT(*) FROM protected_objects WHERE deleted_at IS NULL"
        ).fetchone()[0]
        total_size = self.conn.execute(
            "SELECT COALESCE(SUM(size), 0) FROM protected_objects WHERE deleted_at IS NULL"
        ).fetchone()[0]

        # Дисковое пространство.
        disk_usage = shutil.disk_usage(self.storage_root)

        return {
            "storage_root": self.storage_root,
            "total_files": total_files,
            "total_size_bytes": total_size,
            "disk_total": disk_usage.total,
            "disk_used": disk_usage.used,
            "disk_free": disk_usage.free,
        }
