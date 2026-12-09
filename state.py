"""Short-lived sealed tokens of the login flow and the post-login redirect policy.

- ``OAuthStateCodec``: CSRF protection of the OAuth round trip (random ``state`` echoed by Google,
  bound to a sealed cookie that also carries where to go afterwards).
- ``PendingLinkCodec``: the Google identity waiting for the customer's password before being linked.
- ``PendingProfileCodec``: the Google sign-up waiting for the missing account data.
- ``TwoFactorCodec``: the sign-in waiting for the second factor (the core pre-auth token never reaches
  scripts or URLs) and the link to create once it is given.
All are sealed (encrypted + authenticated) with a distinct purpose, so one can never be replayed as the other.
"""

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlsplit

from app.core.security import safe_compare
from app.core.security.crypto import seal_payload, unseal_payload

STATE_PURPOSE = "google_login.state"
LINK_PURPOSE = "google_login.link"
PROFILE_PURPOSE = "google_login.profile"
TWO_FACTOR_PURPOSE = "google_login.two_factor"
STATE_TTL_SECONDS = 600
LINK_TTL_SECONDS = 600
PROFILE_TTL_SECONDS = 1800
TWO_FACTOR_TTL_SECONDS = 300  # the lifetime of the core pre-auth token
DEFAULT_NEXT_PATH = "/"
MAX_NEXT_LENGTH = 512
# Customer-facing pages only: never send a freshly signed-in customer to the API, the backoffice or /login
# (the /login page does not run plugin scripts, so the outcome could not be shown there).
_FORBIDDEN_PREFIXES = ("/api", "/backoffice", "/login", "/static")

Sealer = Callable[..., str]
Unsealer = Callable[..., Dict[str, Any]]


class InvalidFlowTokenError(ValueError):
    """The token is missing, tampered with, expired or meant for another step."""


def safe_next_path(candidate: Optional[str]) -> str:
    """A same-site storefront path to return to; anything else (absolute URLs, ``//host``, ...) becomes ``/``."""
    if not candidate or not isinstance(candidate, str) or len(candidate) > MAX_NEXT_LENGTH:
        return DEFAULT_NEXT_PATH
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate) or "\\" in candidate:
        return DEFAULT_NEXT_PATH
    if not candidate.startswith("/") or candidate.startswith("//"):
        return DEFAULT_NEXT_PATH
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return DEFAULT_NEXT_PATH
    path = parts.path or DEFAULT_NEXT_PATH
    lowered = path.lower()
    if any(lowered == p or lowered.startswith(p + "/") for p in _FORBIDDEN_PREFIXES):
        return DEFAULT_NEXT_PATH
    return path + (f"?{parts.query}" if parts.query else "")


class _SealedCodec:
    purpose: str
    ttl_seconds: int

    def __init__(self, seal: Sealer = seal_payload, unseal: Unsealer = unseal_payload):
        self._seal = seal
        self._unseal = unseal

    def _encode(self, data: Dict[str, Any]) -> str:
        return self._seal(data, purpose=self.purpose)

    def _decode(self, token: Optional[str]) -> Dict[str, Any]:
        if not token:
            raise InvalidFlowTokenError("missing token")
        try:
            return self._unseal(token, self.ttl_seconds, expected_purpose=self.purpose)
        except ValueError as exc:
            raise InvalidFlowTokenError(str(exc)) from exc


@dataclass(frozen=True)
class IssuedState:
    state: str  # sent to Google in the authorization URL
    cookie: str  # kept by the browser, checked on the callback
    code_challenge: str = ""  # PKCE: the code is useless without the verifier sealed in the cookie
    nonce: str = ""  # echoed inside the ID token: it ties the token to this sign-in


@dataclass(frozen=True)
class VerifiedState:
    next_path: str
    code_verifier: str
    nonce: str


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


class OAuthStateCodec(_SealedCodec):
    purpose = STATE_PURPOSE
    ttl_seconds = STATE_TTL_SECONDS

    def issue(self, next_path: Optional[str], rerequest: bool = False) -> IssuedState:
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        nonce = secrets.token_urlsafe(32)
        cookie = self._encode(
            {"state": state, "next": safe_next_path(next_path), "rerequest": bool(rerequest), "verifier": verifier, "nonce": nonce}
        )
        return IssuedState(state=state, cookie=cookie, code_challenge=pkce_challenge(verifier), nonce=nonce)

    def verify(self, cookie: Optional[str], returned_state: Optional[str]) -> VerifiedState:
        """What ``cookie`` carried, when ``returned_state`` is the one bound to it."""
        data = self._decode(cookie)
        expected = str(data.get("state") or "")
        if not expected or not returned_state or not safe_compare(str(returned_state), expected):
            raise InvalidFlowTokenError("state mismatch")
        return VerifiedState(
            safe_next_path(data.get("next")), str(data.get("verifier") or ""), str(data.get("nonce") or ""),
        )


@dataclass(frozen=True)
class PendingLink:
    google_id: str
    email: str
    next_path: str


class PendingLinkCodec(_SealedCodec):
    purpose = LINK_PURPOSE
    ttl_seconds = LINK_TTL_SECONDS

    def issue(self, google_id: str, email: str, next_path: str) -> str:
        return self._encode({"sub": str(google_id), "email": email, "next": safe_next_path(next_path)})

    def read(self, token: Optional[str]) -> PendingLink:
        data = self._decode(token)
        google_id, email = str(data.get("sub") or ""), str(data.get("email") or "")
        if not google_id or not email:
            raise InvalidFlowTokenError("incomplete link token")
        return PendingLink(google_id=google_id, email=email, next_path=safe_next_path(data.get("next")))


@dataclass(frozen=True)
class PendingSignup:
    google_id: str
    user_id: int
    next_path: str


class PendingProfileCodec(_SealedCodec):
    purpose = PROFILE_PURPOSE
    ttl_seconds = PROFILE_TTL_SECONDS

    def issue(self, google_id: str, user_id: int, next_path: str) -> str:
        return self._encode({"sub": str(google_id), "uid": int(user_id), "next": safe_next_path(next_path)})

    def read(self, token: Optional[str]) -> PendingSignup:
        data = self._decode(token)
        google_id, user_id = str(data.get("sub") or ""), data.get("uid")
        if not google_id or not isinstance(user_id, int):
            raise InvalidFlowTokenError("incomplete profile token")
        return PendingSignup(google_id=google_id, user_id=user_id, next_path=safe_next_path(data.get("next")))


@dataclass(frozen=True)
class PendingSecondFactor:
    pre_auth_token: str
    next_path: str
    google_id: str = ""  # set when the link is created only after the second factor
    user_id: int = 0


class TwoFactorCodec(_SealedCodec):
    purpose = TWO_FACTOR_PURPOSE
    ttl_seconds = TWO_FACTOR_TTL_SECONDS

    def issue(self, pre_auth_token: str, next_path: str, google_id: str = "", user_id: int = 0) -> str:
        return self._encode({"pre": pre_auth_token, "next": safe_next_path(next_path), "sub": google_id, "uid": user_id})

    def read(self, token: Optional[str]) -> PendingSecondFactor:
        data = self._decode(token)
        if not data.get("pre"):
            raise InvalidFlowTokenError("incomplete two factor token")
        return PendingSecondFactor(
            pre_auth_token=str(data["pre"]), next_path=safe_next_path(data.get("next")),
            google_id=str(data.get("sub") or ""), user_id=int(data.get("uid") or 0),
        )
