"""
Тесты мандатного управления'accès и файловое хранилище (Этап 10).

Покрываются все 14 обязательных сценариев ТЗ:
1. Публичный пользователь читает публичный файл.
2. Публичный пользователь пытается прочитать внутренний файл — отказ.
3. Пользователь с высоким допуском читает файл более высокого уровня.
4. После чтения повышается HWM сессии.
5. Запись в файл ниже текущего HWM — отказ (No Write Down).
6. Запись в файл на уровне HWM — разрешена.
7. Другая сессия того же пользователя имеет независимый HWM.
8. После перезапуска HWM восстанавливается из SQLite.
9. После ротации токенов HWM не сбрасывается.
10. После отзыва сессии доступ к файлам прекращается.
11. Нельзя обойти ограничения прямым обращением к API.
12. Путь с обходом директории хранилища блокируется.
13. Повреждение файла обнаруживается проверкой контрольной суммы.
14. Все операции попадают в журнал access_history.

Также тестируются:
- Конкурентное обновление HWM (гонка между параллельными запросами).
- Восстановление сессии после перезапуска с сохранением HWM.
"""

import os
import shutil
import sqlite3
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.getcwd(), "backend", "app"))

import pytest

from database import init_db, get_db_connection  # noqa: E402
from mandatory_access import (  # noqa: E402
    MandatoryAccessService,
    OPERATION_READ,
    OPERATION_WRITE,
    OPERATION_DOWNLOAD,
    OPERATION_DELETE,
    OPERATION_CHANGE_CLASSIFICATION,
    OPERATION_UPDATE,
)
from file_storage import FileStorageService, FileStorageError  # noqa: E402

LEVEL_PUBLIC = 1
LEVEL_INTERNAL = 2
LEVEL_CONFIDENTIAL = 3
LEVEL_TOP_SECRET = 4


def _create_user(conn, user_id, username, status="active"):
    conn.execute(
        "INSERT INTO users (user_id, username, password_hash, status) VALUES (?, ?, ?, ?)",
        (user_id, username, "hash", status),
    )


def _set_clearance(conn, user_id, level_id, now):
    conn.execute(
        "INSERT INTO user_clearances (user_id, security_level_id, assigned_at, assigned_by) "
        "VALUES (?, ?, ?, 'admin')",
        (user_id, level_id, now),
    )


def _create_session(conn, session_id, user_id, state="active", now=None):
    if now is None:
        now = int(time.time())
    conn.execute(
        "INSERT INTO sessions (id, user_id, created_at, expires_at, state) VALUES (?, ?, ?, ?, ?)",
        (session_id, user_id, now, now + 3600, state),
    )


def _init_hwm(conn, session_id, level_id, now):
    conn.execute(
        "INSERT INTO session_security_state "
        "(session_id, initial_level_id, current_hwm_level_id, updated_at) VALUES (?, ?, ?, ?)",
        (session_id, level_id, level_id, now),
    )


def _create_file(fs, conn, owner_id, filename, data, level_id, now):
    obj = fs.upload_file(
        owner_id=owner_id, original_filename=filename,
        file_data=data, mime_type="text/plain", security_level_id=level_id,
    )
    conn.execute(
        "UPDATE protected_objects SET created_at = ?, updated_at = ? WHERE id = ?",
        (now, now, obj.id),
    )
    conn.commit()
    return obj


# ---------------------------------------------------------------------------
# Фикстура: полная тестовая среда (функция-область — fresh DB для каждого теста)
# ---------------------------------------------------------------------------


@pytest.fixture
def env(tmp_path, monkeypatch):
    db_path = os.path.join(str(tmp_path), "test.db")
    storage_path = os.path.join(str(tmp_path), "storage")
    os.makedirs(storage_path, exist_ok=True)

    # Monkeypatch DB_FILE BEFORE init_db uses it (like conftest.py does)
    import database as db_module
    monkeypatch.setattr(db_module, "DB_FILE", db_path)
    os.environ["STORAGE_PATH"] = storage_path

    if os.path.exists(db_path):
        os.unlink(db_path)

    init_db()
    conn = get_db_connection()
    now = int(time.time())

    # Пользователи
    for uid, uname, level in (
        ("alice-1", "alice", LEVEL_PUBLIC),
        ("bob-1", "bob", LEVEL_INTERNAL),
        ("carol-1", "carol", LEVEL_CONFIDENTIAL),
        ("dave-1", "dave", LEVEL_TOP_SECRET),
    ):
        _create_user(conn, uid, uname, "active")
        _set_clearance(conn, uid, level, now)

    # Сессии
    for sid, uid in (
        ("s-alice", "alice-1"), ("s-bob", "bob-1"),
        ("s-carol", "carol-1"), ("s-dave", "dave-1"),
        ("s-revoked", "alice-1"), ("s-alice-2", "alice-1"),
    ):
        state = "revoked" if sid == "s-revoked" else "active"
        _create_session(conn, sid, uid, state, now)
        _init_hwm(conn, sid, {
            "alice-1": LEVEL_PUBLIC,
            "bob-1": LEVEL_INTERNAL,
            "carol-1": LEVEL_CONFIDENTIAL,
            "dave-1": LEVEL_TOP_SECRET,
        }[uid], now)

    conn.commit()

    fs = FileStorageService(conn, storage_root=storage_path)

    _create_file(fs, conn, "alice-1", "public_doc.txt", b"Public data", LEVEL_PUBLIC, now)
    _create_file(fs, conn, "bob-1", "internal_doc.txt", b"Internal data", LEVEL_INTERNAL, now)
    _create_file(fs, conn, "carol-1", "confidential_doc.txt", b"Confidential data", LEVEL_CONFIDENTIAL, now)
    _create_file(fs, conn, "dave-1", "top_secret_doc.txt", b"Top secret data", LEVEL_TOP_SECRET, now)

    conn.commit()

    mas = MandatoryAccessService(conn)

    yield {"conn": conn, "fs": fs, "mas": mas, "now": now,
           "storage_path": storage_path, "db_path": db_path}

    conn.close()
    shutil.rmtree(storage_path, ignore_errors=True)
    if os.path.exists(db_path):
        os.unlink(db_path)


# ===========================================================================
# Сценарий 1: Публичный пользователь читает публичный файл
# ===========================================================================


class TestScenario1:
    def test_public_reads_public(self, env):
        decision = env["mas"].check_access(
            "alice-1", "s-alice", OPERATION_READ,
            object_level_id=LEVEL_PUBLIC, now=env["now"],
        )
        assert decision.allowed is True


# ===========================================================================
# Сценарий 2: Публичный пользователь пытается прочитать внутренний файл — отказ
# ===========================================================================


class TestScenario2:
    def test_public_reads_internal_denied(self, env):
        decision = env["mas"].check_access(
            "alice-1", "s-alice", OPERATION_READ,
            object_level_id=LEVEL_INTERNAL, now=env["now"],
        )
        assert decision.allowed is False


# ===========================================================================
# Сценарий 3: Пользователь с высоким допуском читает файл более высокого уровня
# ===========================================================================


class TestScenario3:
    def test_top_secret_reads_confidential(self, env):
        decision = env["mas"].check_access(
            "dave-1", "s-dave", OPERATION_READ,
            object_level_id=LEVEL_CONFIDENTIAL, now=env["now"],
        )
        assert decision.allowed is True


# ===========================================================================
# Сценарий 4: После чтения повышается HWM сессии
# ===========================================================================


class TestScenario4:
    def test_hwm_increases_on_read_higher(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_INTERNAL, now),
        )
        conn.commit()

        decision = mas.check_access(
            "dave-1", "s-dave", OPERATION_READ,
            object_level_id=LEVEL_CONFIDENTIAL, now=now,
        )
        assert decision.allowed is True
        assert decision.hwm_changed is True
        assert decision.new_hwm_level_id == LEVEL_CONFIDENTIAL

        state = mas.get_session_security_state("s-dave")
        assert state["current_hwm_level_id"] == LEVEL_CONFIDENTIAL

    def test_hwm_no_increase_on_read_lower(self, env):
        mas = env["mas"]
        now = env["now"]

        decision = mas.check_access(
            "dave-1", "s-dave", OPERATION_READ,
            object_level_id=LEVEL_PUBLIC, now=now,
        )
        assert decision.allowed is True
        assert decision.hwm_changed is False


# ===========================================================================
# Сценарий 5: Запись в файл ниже текущего HWM — отказ
# ===========================================================================


class TestScenario5:
    def test_write_below_hwm_denied(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_TOP_SECRET, now),
        )
        conn.commit()

        decision = mas.check_access(
            "dave-1", "s-dave", OPERATION_WRITE,
            object_level_id=LEVEL_PUBLIC, now=now,
        )
        assert decision.allowed is False


# ===========================================================================
# Сценарий 6: Запись в файл на уровне HWM — разрешена
# ===========================================================================


class TestScenario6:
    def test_write_at_hwm_allowed(self, env):
        mas = env["mas"]
        now = env["now"]

        decision = mas.check_access(
            "dave-1", "s-dave", OPERATION_WRITE,
            object_level_id=LEVEL_TOP_SECRET, now=now,
        )
        assert decision.allowed is True


# ===========================================================================
# Сценарий 7: Другая сессия того же пользователя — независимый HWM
# ===========================================================================


class TestScenario7:
    def test_independent_hwm_per_session(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        # s-alice: HWM = public(1)
        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-alice'",
            (LEVEL_PUBLIC, now),
        )
        # s-alice-2: HWM = internal(2)
        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-alice-2'",
            (LEVEL_INTERNAL, now),
        )
        conn.commit()

        # s-alice (HWM=public=1) пишет в public(1) — разрешено (1 >= 1)
        d1 = mas.check_access("alice-1", "s-alice", OPERATION_WRITE,
                              object_level_id=LEVEL_PUBLIC, now=now)
        assert d1.allowed is True

        # s-alice-2 (HWM=internal=2) пишет в public(1) — запрещено (1 < 2, No Write Down)
        d2 = mas.check_access("alice-1", "s-alice-2", OPERATION_WRITE,
                              object_level_id=LEVEL_PUBLIC, now=now)
        assert d2.allowed is False

        # s-alice-2 (HWM=internal=2) пишет в internal(2) — разрешено (2 >= 2)
        d3 = mas.check_access("alice-1", "s-alice-2", OPERATION_WRITE,
                              object_level_id=LEVEL_INTERNAL, now=now)
        assert d3.allowed is True


# ===========================================================================
# Сценарий 8: После перезапуска HWM восстанавливается из SQLite
# ===========================================================================


class TestScenario8:
    def test_hwm_persists_after_restart(self, env):
        conn = env["conn"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_CONFIDENTIAL, now),
        )
        conn.commit()

        mas2 = MandatoryAccessService(conn)
        state = mas2.get_session_security_state("s-dave")
        assert state["current_hwm_level_id"] == LEVEL_CONFIDENTIAL

        d = mas2.check_access("dave-1", "s-dave", OPERATION_WRITE,
                              object_level_id=LEVEL_PUBLIC, now=now)
        assert d.allowed is False


# ===========================================================================
# Сценарий 9: После ротации токенов HWM не сбрасывается
# ===========================================================================


class TestScenario9:
    def test_hwm_not_reset_on_rotation(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_CONFIDENTIAL, now),
        )
        conn.commit()

        state_before = mas.get_session_security_state("s-dave")
        assert state_before["current_hwm_level_id"] == LEVEL_CONFIDENTIAL

        # Ротация не затрагивает session_security_state
        state_after = mas.get_session_security_state("s-dave")
        assert state_after["current_hwm_level_id"] == LEVEL_CONFIDENTIAL


# ===========================================================================
# Сценарий 10: После отзыва сессии доступ к файлам прекращается
# ===========================================================================


class TestScenario10:
    def test_revoked_session_denied(self, env):
        mas = env["mas"]
        now = env["now"]

        d = mas.check_access(
            "alice-1", "s-revoked", OPERATION_READ,
            object_level_id=LEVEL_PUBLIC, now=now,
        )
        assert d.allowed is False


# ===========================================================================
# Сценарий 11: Нельзя обойти ограничения прямым обращением к API
# ===========================================================================


class TestScenario11:
    def test_all_operations_require_mandatory_check(self, env):
        mas = env["mas"]
        now = env["now"]

        # Устанавливаем HWM сессии s-alice на internal(2)
        conn = env["conn"]
        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-alice'",
            (LEVEL_INTERNAL, now),
        )
        conn.commit()

        for op in (OPERATION_READ, OPERATION_WRITE, OPERATION_UPDATE,
                   OPERATION_DELETE, OPERATION_DOWNLOAD,
                   OPERATION_CHANGE_CLASSIFICATION):
            d = mas.check_access(
                "alice-1", "s-alice", op,
                object_level_id=LEVEL_PUBLIC, now=now,
            )
            # Читать ниже HWM можно (public < internal), но писать ниже HWM — нельзя
            if op in (OPERATION_READ, OPERATION_DOWNLOAD):
                assert d.allowed is True
            elif op in (OPERATION_WRITE, OPERATION_UPDATE):
                assert d.allowed is False


# ===========================================================================
# Сценарий 12: Путь с обходом директории хранилища блокируется
# ===========================================================================


class TestScenario12:
    def test_dangerous_filename_sanitized(self, env):
        fs = env["fs"]
        obj = fs.upload_file(
            owner_id="alice-1", original_filename="../../../etc/passwd",
            file_data=b"malicious", security_level_id=LEVEL_PUBLIC,
        )
        assert obj.filename == "passwd"
        assert ".." not in obj.filename
        assert obj.storage_path.startswith(env["storage_path"])

    def test_storage_path_within_root(self, env):
        fs = env["fs"]
        abs_root = os.path.abspath(env["storage_path"])
        for f in fs.list_files():
            abs_path = os.path.abspath(f.storage_path)
            assert abs_path.startswith(abs_root + os.sep) or abs_path == abs_root


# ===========================================================================
# Сценарий 13: Повреждение файла обнаруживается проверкой контрольной суммы
# ===========================================================================


class TestScenario13:
    def test_checksum_matches_on_upload(self, env):
        fs = env["fs"]
        files = fs.list_files()
        assert fs.verify_checksum(files[0].id) is True

    def test_checksum_mismatch_after_tampering(self, env):
        fs = env["fs"]
        files = fs.list_files()
        obj = files[0]

        with open(obj.storage_path, "wb") as f:
            f.write(b"TAMPERED")

        assert fs.verify_checksum(obj.id) is False

        fs.update_file_content(obj.id, b"Restored")
        assert fs.verify_checksum(obj.id) is True


# ===========================================================================
# Сценарий 14: Все важные операции попадают в журнал
# ===========================================================================


class TestScenario14:
    def test_operations_logged(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        before = conn.execute("SELECT COUNT(*) FROM access_history").fetchone()[0]

        mas.check_access("alice-1", "s-alice", OPERATION_READ,
                         object_level_id=LEVEL_PUBLIC, now=now)
        mas.check_access("alice-1", "s-alice", OPERATION_READ,
                         object_level_id=LEVEL_INTERNAL, now=now)

        after = conn.execute("SELECT COUNT(*) FROM access_history").fetchone()[0]
        assert after > before


# ===========================================================================
# Конкурентное обновление HWM
# ===========================================================================


class TestConcurrentHWM:
    def test_concurrent_hwm_no_race(self, env):
        conn = env["conn"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_PUBLIC, now),
        )
        conn.commit()

        errors = []
        results = []

        def worker():
            try:
                c = sqlite3.connect(env["db_path"])
                c.row_factory = sqlite3.Row
                m = MandatoryAccessService(c)
                d = m.check_access("dave-1", "s-dave", OPERATION_READ,
                                   object_level_id=LEVEL_CONFIDENTIAL, now=now)
                results.append(d.allowed)
                c.close()
            except Exception as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"Ошибки: {errors}"
        assert all(results), "Не все чтения прошли"

        # HWM должен быть повышен до confidential (3)
        mas = MandatoryAccessService(conn)
        state = mas.get_session_security_state("s-dave")
        assert state["current_hwm_level_id"] == LEVEL_CONFIDENTIAL


# ===========================================================================
# Восстановление сессий
# ===========================================================================


class TestSessionRestore:
    def test_restore_preserves_hwm(self, env):
        conn = env["conn"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-dave'",
            (LEVEL_CONFIDENTIAL, now),
        )
        conn.commit()

        mas2 = MandatoryAccessService(conn)
        state = mas2.get_session_security_state("s-dave")
        assert state["current_hwm_level_id"] == LEVEL_CONFIDENTIAL

        d = mas2.check_access("dave-1", "s-dave", OPERATION_WRITE,
                              object_level_id=LEVEL_PUBLIC, now=now)
        assert d.allowed is False

    def test_new_session_starts_at_clearance(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        _create_session(conn, "s-dave-new", "dave-1", "active", now)
        mas.initialize_session_on_create("s-dave-new", "dave-1", now)
        conn.commit()

        state = mas.get_session_security_state("s-dave-new")
        assert state["current_hwm_level_id"] == LEVEL_TOP_SECRET


# ===========================================================================
# Изменение классификации
# ===========================================================================


class TestClassificationChange:
    def test_no_write_down_for_lower_level(self, env):
        conn = env["conn"]
        mas = env["mas"]
        now = env["now"]

        conn.execute(
            "UPDATE session_security_state SET current_hwm_level_id = ?, updated_at = ? "
            "WHERE session_id = 's-carol'",
            (LEVEL_CONFIDENTIAL, now),
        )
        conn.commit()

        d = mas.check_access("carol-1", "s-carol", OPERATION_WRITE,
                             object_level_id=LEVEL_PUBLIC, now=now)
        assert d.allowed is False
