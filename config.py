"""Plugin configuration read from the store ``extra_settings`` (SRP: parsing only, no I/O)."""

from dataclasses import dataclass
from typing import Any, Mapping

from app.core.security import decrypt_field

CLIENT_ID_KEY = "google_login_client_id"
CLIENT_SECRET_KEY = "google_login_client_secret"  # "secret" in the key: the core stores it encrypted and masks it
AUTO_CREATE_KEY = "google_login_auto_create"
CONFIRM_EMAIL_KEY = "google_login_confirm_email"


def _as_bool(value: Any, default: bool) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@dataclass(frozen=True)
class GoogleLoginConfig:
    client_id: str
    client_secret: str
    auto_create_accounts: bool = True
    confirm_email: bool = True

    @property
    def is_configured(self) -> bool:
        return bool(self.client_id and self.client_secret)

    @classmethod
    def from_settings(cls, extra: Mapping[str, Any]) -> "GoogleLoginConfig":
        extra = extra or {}
        return cls(
            client_id=str(extra.get(CLIENT_ID_KEY) or "").strip(),
            client_secret=(decrypt_field(extra.get(CLIENT_SECRET_KEY) or "") or "").strip(),
            auto_create_accounts=_as_bool(extra.get(AUTO_CREATE_KEY), default=True),
            confirm_email=_as_bool(extra.get(CONFIRM_EMAIL_KEY), default=True),
        )
