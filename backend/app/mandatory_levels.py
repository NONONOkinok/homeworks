"""
Конфигурация уровней для мандатного управления доступом.

Все уровни определяются здесь централизованно. Изменение списка уровней
не требует переписывания логики авторизации — достаточно обновить этот файл
и применить миграцию базы данных.

ВАЖНО: Метки конфиденциальности (Белла-ЛаПадула) и метки целостности (Biba)
хранятся и настраиваются ОТДЕЛЬНО. Не смешивайте эти концепции.

Модель Белла — ЛаПадулы (конфиденциальность):
- No Read Up: субъект не может читать объект с уровнем конфиденциальности
  выше своего постоянного допуска.
- No Write Down: субъект не может писать объект с уровнем конфиденциальности
  ниже своего текущего HWM.

Механизм High Water Mark (конфиденциальность):
- При чтении объекта с уровнем конфиденциальности выше текущего HWM сессии,
  HWM повышается до уровня объекта.
- HWM не понижается в течение жизни сессии.

Модель Biba (целостность) — ПОДГОТОВКА к будущей реализации:
- No Read Down: субъект не может читать объект с уровнем целостности ниже
  своего текущего уровня (предотвращает заражение от менее надёжных объектов).
- No Write Up: субъект не может писать в объект с уровнем целостности выше
  своего текущего уровня (предотвращает подделку более надёжных объектов).

Механизм Low Water Mark (целостность) — ПОДГОТОВКА:
- При записи в объект с уровнем целостности выше текущего LWM сессии,
  LWM повышается до уровня объекта.
- LWM не понижается в течение жизни сессии.
- LWM НЕ должен использоваться для проверок конфиденциальности (HWM).

В текущем этапе таблицы для целостности созданы, но логика проверки
целостности ещё не реализуется.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class SecurityLevel:
    """Один уровень конфиденциальности (Белла-ЛаПадула)."""

    id: int
    name: str
    level: int
    description: str


@dataclass(frozen=True)
class IntegrityLevel:
    """Один уровень целостности (модель Biba — подготовка).

    Хранится отдельно от SecurityLevel. Не смешивать с метками
    конфиденциальности.
    """

    id: int
    name: str
    level: int
    description: str


# =====================================================================
# Уровни конфиденциальности (Белла-ЛаПадула)
# =====================================================================

# Чем больше число, тем выше уровень секретности.
SECURITY_LEVELS: tuple[SecurityLevel, ...] = (
    SecurityLevel(id=1, name="public", level=1, description="Публичный уровень конфиденциальности"),
    SecurityLevel(id=2, name="internal", level=2, description="Внутренний уровень конфиденциальности"),
    SecurityLevel(id=3, name="confidential", level=3, description="Конфиденциальный уровень конфиденциальности"),
    SecurityLevel(id=4, name="top_secret", level=4, description="Совершенно секретный уровень конфиденциальности"),
)

# Поиск по ID и по имени.
_SECURITY_LEVEL_BY_ID: dict[int, SecurityLevel] = {lvl.id: lvl for lvl in SECURITY_LEVELS}
_SECURITY_LEVEL_BY_NAME: dict[str, SecurityLevel] = {lvl.name: lvl for lvl in SECURITY_LEVELS}


def get_security_level_by_id(level_id: int) -> SecurityLevel | None:
    """Возвращает уровень конфиденциальности по идентификатору или None."""
    return _SECURITY_LEVEL_BY_ID.get(level_id)


def get_security_level_by_name(name: str) -> SecurityLevel | None:
    """Возвращает уровень конфиденциальности по имени или None."""
    return _SECURITY_LEVEL_BY_NAME.get(name)


def validate_security_level_id(level_id: int) -> None:
    """Проверяет, что идентификатор уровня конфиденциальности существует."""
    if level_id not in _SECURITY_LEVEL_BY_ID:
        raise ValueError(f"Неизвестный уровень конфиденциальности: {level_id}")


def validate_security_level_name(name: str) -> None:
    """Проверяет, что имя уровня конфиденциальности существует."""
    if name not in _SECURITY_LEVEL_BY_NAME:
        raise ValueError(f"Неизвестный уровень конфиденциальности: {name}")


def compare_security_levels(left_id: int, right_id: int) -> int:
    """
    Сравнивает два уровня конфиденциальности.

    Возвращает:
      -1 если left < right
       0 если left == right
       1 если left > right
    """
    left = _SECURITY_LEVEL_BY_ID[left_id]
    right = _SECURITY_LEVEL_BY_ID[right_id]
    if left.level < right.level:
        return -1
    if left.level > right.level:
        return 1
    return 0


def is_security_level_at_least(level_id: int, min_level_id: int) -> bool:
    """Возвращает True если level_id >= min_level_id."""
    return compare_security_levels(level_id, min_level_id) >= 0


def is_security_level_at_most(level_id: int, max_level_id: int) -> bool:
    """Возвращает True если level_id <= max_level_id."""
    return compare_security_levels(level_id, max_level_id) <= 0


# =====================================================================
# Уровни целостности (модель Biba — подготовка)
# =====================================================================

# Чем больше число, тем выше уровень целостности (более надёжный).
INTEGRITY_LEVELS: tuple[IntegrityLevel, ...] = (
    IntegrityLevel(id=1, name="untrusted", level=1, description="Недоверенный уровень целостности"),
    IntegrityLevel(id=2, name="low", level=2, description="Низкий уровень целостности"),
    IntegrityLevel(id=3, name="medium", level=3, description="Средний уровень целостности"),
    IntegrityLevel(id=4, name="high", level=4, description="Высокий уровень целостности"),
    IntegrityLevel(id=5, name="system", level=5, description="Системный уровень целостности"),
)

# Поиск по ID и по имени.
_INTEGRITY_LEVEL_BY_ID: dict[int, IntegrityLevel] = {lvl.id: lvl for lvl in INTEGRITY_LEVELS}
_INTEGRITY_LEVEL_BY_NAME: dict[str, IntegrityLevel] = {lvl.name: lvl for lvl in INTEGRITY_LEVELS}


def get_integrity_level_by_id(level_id: int) -> IntegrityLevel | None:
    """Возвращает уровень целостности по идентификатору или None."""
    return _INTEGRITY_LEVEL_BY_ID.get(level_id)


def get_integrity_level_by_name(name: str) -> IntegrityLevel | None:
    """Возвращает уровень целостности по имени или None."""
    return _INTEGRITY_LEVEL_BY_NAME.get(name)


def validate_integrity_level_id(level_id: int) -> None:
    """Проверяет, что идентификатор уровня целостности существует."""
    if level_id not in _INTEGRITY_LEVEL_BY_ID:
        raise ValueError(f"Неизвестный уровень целостности: {level_id}")


def validate_integrity_level_name(name: str) -> None:
    """Проверяет, что имя уровня целостности существует."""
    if name not in _INTEGRITY_LEVEL_BY_NAME:
        raise ValueError(f"Неизвестный уровень целостности: {name}")


def compare_integrity_levels(left_id: int, right_id: int) -> int:
    """
    Сравнивает два уровня целостности.

    Возвращает:
      -1 если left < right
       0 если left == right
       1 если left > right
    """
    left = _INTEGRITY_LEVEL_BY_ID[left_id]
    right = _INTEGRITY_LEVEL_BY_ID[right_id]
    if left.level < right.level:
        return -1
    if left.level > right.level:
        return 1
    return 0


def is_integrity_level_at_least(level_id: int, min_level_id: int) -> bool:
    """Возвращает True если level_id >= min_level_id."""
    return compare_integrity_levels(level_id, min_level_id) >= 0


def is_integrity_level_at_most(level_id: int, max_level_id: int) -> bool:
    """Возвращает True если level_id <= max_level_id."""
    return compare_integrity_levels(level_id, max_level_id) <= 0


# Номера миграций для таблиц мандатного доступа.
MANDATORY_ACCESS_MIGRATION_VERSION = 6
INTEGRITY_LEVELS_MIGRATION_VERSION = 7
