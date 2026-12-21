"""
Конфигурация уровней конфиденциальности для мандатного управления доступом.

Все уровни определяются здесь централизованно. Изменение списка уровней
не требует переписывания логики авторизации — достаточно обновить этот файл
и применить миграцию базы данных.

Модель Белла — ЛаПадулы:
- No Read Up: субъект не может читать объект с уровнем выше своего допуска.
- No Write Down: субъект не может писать объект с уровнем ниже своего текущего HWM.

Механизм High Water Mark:
- При чтении объекта с уровнем выше текущего HWM сессии, HWM повышается до уровня объекта.
- HWM не понижается в течение жизни сессии.
- После повышения HWM запись в объекты с более низким уровнем запрещена.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class SecurityLevel:
    """Один уровень конфиденциальности."""

    id: int
    name: str
    level: int
    description: str


# Иерархия уровней конфиденциальности.
# Чем больше число, тем выше уровень секретности.
SECURITY_LEVELS: tuple[SecurityLevel, ...] = (
    SecurityLevel(id=1, name="public", level=1, description="Публичный уровень доступа"),
    SecurityLevel(id=2, name="internal", level=2, description="Внутренний уровень доступа"),
    SecurityLevel(id=3, name="confidential", level=3, description="Конфиденциальный уровень доступа"),
    SecurityLevel(id=4, name="top_secret", level=4, description="Совершенно секретный уровень доступа"),
)

# Поиск по ID и по имени.
_LEVEL_BY_ID: dict[int, SecurityLevel] = {lvl.id: lvl for lvl in SECURITY_LEVELS}
_LEVEL_BY_NAME: dict[str, SecurityLevel] = {lvl.name: lvl for lvl in SECURITY_LEVELS}


def get_level_by_id(level_id: int) -> SecurityLevel | None:
    """Возвращает уровень по идентификатору или None."""
    return _LEVEL_BY_ID.get(level_id)


def get_level_by_name(name: str) -> SecurityLevel | None:
    """Возвращает уровень по имени или None."""
    return _LEVEL_BY_NAME.get(name)


def get_level_by_value(value: int) -> SecurityLevel | None:
    """Возвращает уровень по числовому значению или None."""
    for lvl in SECURITY_LEVELS:
        if lvl.level == value:
            return lvl
    return None


def validate_level_id(level_id: int) -> None:
    """Проверяет, что идентификатор уровня существует."""
    if level_id not in _LEVEL_BY_ID:
        raise ValueError(f"Неизвестный уровень безопасности: {level_id}")


def validate_level_name(name: str) -> None:
    """Проверяет, что имя уровня существует."""
    if name not in _LEVEL_BY_NAME:
        raise ValueError(f"Неизвестный уровень безопасности: {name}")


def compare_levels(left_id: int, right_id: int) -> int:
    """
    Сравнивает два уровня безопасности.

    Возвращает:
      -1 если left < right
       0 если left == right
       1 если left > right
    """
    left = _LEVEL_BY_ID[left_id]
    right = _LEVEL_BY_ID[right_id]
    if left.level < right.level:
        return -1
    if left.level > right.level:
        return 1
    return 0


def is_level_at_least(level_id: int, min_level_id: int) -> bool:
    """Возвращает True если level_id >= min_level_id."""
    return compare_levels(level_id, min_level_id) >= 0


def is_level_at_most(level_id: int, max_level_id: int) -> bool:
    """Возвращает True если level_id <= max_level_id."""
    return compare_levels(level_id, max_level_id) <= 0


# Номер следующей миграции для таблиц мандатного доступа.
MANDATORY_ACCESS_MIGRATION_VERSION = 6
