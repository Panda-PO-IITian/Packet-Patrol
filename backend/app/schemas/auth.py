"""Authentication schemas."""

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    must_change_password: bool = False

    model_config = ConfigDict(from_attributes=True)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    full_name: str = Field(min_length=1, max_length=255)
    email: str = Field(max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    role: Literal["ANALYST", "LEAD"] = "ANALYST"
    password: str = Field(min_length=12, max_length=256, repr=False)

    @field_validator("username")
    @classmethod
    def reserve_legacy_aliases(cls, value: str) -> str:
        if value.lower() in {"c_harris", "m_vance", "system"}:
            raise ValueError("Reserved operator ID.")
        return value

    @field_validator("full_name", "password")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("A value is required.")
        return value


class LoginRequest(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=256, repr=False)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=256, repr=False)
    new_password: str = Field(max_length=256, repr=False)
