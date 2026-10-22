from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import ClassVar

PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)

ALLOWED_ACTIONS = frozenset({"login_success", "login_failure", "logout"})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User:
    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        password: str,
        active: bool = True,
    ) -> None:
        self.username: str = username
        self.email = email
        self.role: str = role
        self.active: bool = active
        self.__password_hash: bytes = b""
        self.__password_salt: bytes = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or EMAIL_PATTERN.fullmatch(value) is None:
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _derive(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком")
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self._derive(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str):
            return False
        candidate = self._derive(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        state = "активний" if self.active else "неактивний"
        return f"User(username={self.username}, email={self.email}, role={self.role}, {state})"


class Admin(User):
    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: Iterable[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(username, email, "admin", password, active)

        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) or "немає"
        return f"{super().__str__()} | permissions: {perms}"


class Session:
    def __init__(self, ip: str, login_time: datetime | None = None) -> None:
        self.ip: str = ip
        self.login_time: datetime = login_time or _utcnow()
        self.last_activity: datetime = self.login_time

    def touch(self) -> None:
        self.last_activity = _utcnow()

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        return _utcnow() - self.last_activity <= timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditRecord:
    username: str
    action: str
    timestamp: datetime = field(default_factory=_utcnow)

    def __str__(self) -> str:
        return (
            f"{self.timestamp:%Y-%m-%d %H:%M:%S} UTC | {self.username} | {self.action}"
        )


class AuditLog:
    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    @property
    def records(self) -> list[AuditRecord]:
        return list(self._records)

    def add_log(self, username: str, action: str) -> AuditRecord:
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"Невідома дія: {action!r}")
        record = AuditRecord(username=username, action=action)
        self._records.append(record)
        return record

    def show_all(self) -> None:
        if not self._records:
            print("Журнал аудиту порожній")
        for record in self._records:
            print(record)


class UserAccount:
    _ALLOWED_KEYS: ClassVar[dict[str, tuple[type, ...]]] = {
        "user": (User,),
        "session": (Session, type(None)),
        "audit_log": (AuditLog,),
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self._user: User = user
        self._session: Session | None = session
        self._audit_log: AuditLog = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        user = self._user
        ok = username == user.username and user.active and user.check_password(password)
        if not ok:
            self._audit_log.add_log(username, "login_failure")
            return False
        self._session = Session(ip)
        self._session.touch()
        self._audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        return self._session is not None and self._session.is_active(
            SESSION_TIMEOUT_SEC
        )

    def logout(self) -> bool:
        if self._session is None:
            return False
        self._session = None
        self._audit_log.add_log(self._user.username, "logout")
        return True

    def __getitem__(self, key: str):
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        return getattr(self, f"_{key}")

    def __setitem__(self, key: str, value) -> None:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        if not isinstance(value, self._ALLOWED_KEYS[key]):
            raise TypeError(
                f"Неправильний тип значення для ключа {key!r}: {type(value).__name__}"
            )
        setattr(self, f"_{key}", value)
