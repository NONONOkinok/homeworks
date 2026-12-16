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