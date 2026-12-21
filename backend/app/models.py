"""Pydantic-схемы для запросов и ответов бэкенд-API."""

from typing import List, Optional
from pydantic import BaseModel


class RegisterRequest(BaseModel):
    username: str
    password: str
    confirm: str


class RegisterResponse(BaseModel):
    user_id: str
    session_id: str
    access_token: str
    refresh_token: str
    access_expires_at: int
    refresh_expires_at: int


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    user_id: str
    session_id: str
    access_token: str
    refresh_token: str
    access_expires_at: int
    refresh_expires_at: int


class SessionInfo(BaseModel):
    session_id: str
    created_at: int
    last_activity_at: Optional[int] = None
    expires_at: int
    absolute_expires_at: Optional[int] = None
    state: str


class SessionsListResponse(BaseModel):
    sessions: List[SessionInfo]


class RefreshResponse(BaseModel):
    session_id: str
    user_id: str
    access_token: str
    refresh_token: str
    access_expires_at: int
    refresh_expires_at: int
    token_id: str


class RevokeResponse(BaseModel):
    ok: bool


class RestoreRequest(BaseModel):
    session_id: str


class RestoreResponse(BaseModel):
    session_id: str
    user_id: str
    access_token: str
    refresh_token: str
    access_expires_at: int
    refresh_expires_at: int
    token_id: str


class ErrorResponse(BaseModel):
    detail: str


# --- Схемы мандатного управления'accès ---

class SecurityLevelInfo(BaseModel):
    id: int
    name: str
    level: int
    description: str | None = None


class IntegrityLevelInfo(BaseModel):
    id: int
    name: str
    level: int
    description: str | None = None


class UserClearanceInfo(BaseModel):
    user_id: str
    security_level_id: int
    assigned_at: int
    assigned_by: str | None = None


class ProtectedObjectInfo(BaseModel):
    id: str
    owner_id: str
    filename: str
    storage_path: str
    mime_type: str | None = None
    size: int | None = None
    security_level_id: int
    integrity_level_id: int | None = None
    checksum: str | None = None
    created_at: int
    updated_at: int | None = None
    deleted_at: int | None = None


class SessionSecurityStateInfo(BaseModel):
    session_id: str
    initial_level_id: int
    current_hwm_level_id: int
    current_lwm_level_id: int | None = None
    updated_at: int


class AccessHistoryInfo(BaseModel):
    id: int
    user_id: str
    session_id: str | None = None
    object_id: str | None = None
    operation: str
    result: str
    reason: str | None = None
    previous_level_id: int | None = None
    new_level_id: int | None = None
    created_at: int


class AccessCheckRequest(BaseModel):
    user_id: str
    session_id: str
    operation: str
    object_id: str | None = None
    object_level_id: int | None = None


class AccessCheckResponse(BaseModel):
    allowed: bool
    operation: str
    user_id: str
    session_id: str
    object_level_id: int
    user_clearance_level_id: int
    session_hwm_level_id: int
    new_hwm_level_id: int | None = None
    reason: str | None = None


# --- Схемы файловое хранилище ---

class FileUploadRequest(BaseModel):
    filename: str
    mime_type: str | None = None
    security_level_id: int = 1
    integrity_level_id: int | None = None


class FileUploadResponse(BaseModel):
    object_id: str
    filename: str
    storage_path: str
    mime_type: str | None = None
    size: int
    security_level_id: int
    integrity_level_id: int | None = None
    checksum: str | None = None
    created_at: int


class FileInfoResponse(BaseModel):
    object_id: str
    filename: str
    storage_path: str
    mime_type: str | None = None
    size: int | None = None
    security_level_id: int
    integrity_level_id: int | None = None
    checksum: str | None = None
    created_at: int
    updated_at: int | None = None
    deleted_at: int | None = None


class FileMetadataUpdateRequest(BaseModel):
    filename: str | None = None
    mime_type: str | None = None
    security_level_id: int | None = None
    integrity_level_id: int | None = None


class FileClassificationChangeRequest(BaseModel):
    new_security_level_id: int
    new_integrity_level_id: int | None = None


class AccessHistoryResponse(BaseModel):
    id: int
    user_id: str
    session_id: str | None = None
    object_id: str | None = None
    operation: str
    result: str
    reason: str | None = None
    previous_level_id: int | None = None
    new_level_id: int | None = None
    created_at: int


class SessionSecurityStateResponse(BaseModel):
    session_id: str
    initial_level_id: int
    current_hwm_level_id: int
    current_lwm_level_id: int | None = None
    updated_at: int
