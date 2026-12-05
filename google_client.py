"""Sign in with Google: OpenID Connect, server-side authorization code flow with PKCE.

The ID token is read straight from Google's token endpoint over a verified TLS connection, which OpenID
Connect Core (3.1.3.7) accepts in place of checking its signature: the claims are still all validated.
A token received any other way (from the browser, for instance) must never reach this module.
"""

import base64
import binascii
import json
import time
from typing import Any, Callable, Dict, Optional, Protocol
from urllib.parse import urlencode

import httpx

from app.plugins.google_login.account_linker import GoogleProfile
from app.plugins.google_login.config import GoogleLoginConfig

AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
SCOPES = "openid email profile"
TIMEOUT_SECONDS = 10.0
MAX_CLOCK_SKEW_SECONDS = 300


class GoogleOAuthError(Exception):
    """Google refused the code or answered something unusable (never shown verbatim to customers)."""


class IGoogleOAuthClient(Protocol):
    def authorization_url(
        self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "", nonce: str = "",
    ) -> str: ...

    def authenticate(self, code: str, redirect_uri: str, code_verifier: str = "", nonce: str = "") -> GoogleProfile: ...


def _claims_of(id_token: str) -> Dict[str, Any]:
    parts = id_token.split(".")
    if len(parts) != 3:
        raise GoogleOAuthError("malformed ID token")
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (binascii.Error, UnicodeError, ValueError) as exc:
        raise GoogleOAuthError("unreadable ID token") from exc
    if not isinstance(claims, dict):
        raise GoogleOAuthError("ID token claims are not an object")
    return claims


def _text(value: Any) -> Optional[str]:
    return str(value or "").strip() or None


class GoogleOpenIDClient:
    def __init__(
        self,
        config: GoogleLoginConfig,
        http: Optional[httpx.Client] = None,
        clock: Callable[[], float] = time.time,
    ):
        self._config = config
        self._owns_http = http is None
        self._http = http or httpx.Client(timeout=TIMEOUT_SECONDS)
        self._clock = clock

    def close(self) -> None:
        """Release the connections of the client created here (an injected one belongs to its owner)."""
        if self._owns_http:
            self._http.close()

    def authorization_url(
        self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "", nonce: str = "",
    ) -> str:
        params = {
            "client_id": self._config.client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "response_type": "code",
            "scope": SCOPES,
            # ``consent`` shows the permissions again, so a withheld email can be granted.
            "prompt": "consent select_account" if rerequest else "select_account",
        }
        if nonce:
            params["nonce"] = nonce
        if code_challenge:
            params.update(code_challenge=code_challenge, code_challenge_method="S256")
        return f"{AUTHORIZATION_URL}?{urlencode(params)}"

    def authenticate(self, code: str, redirect_uri: str, code_verifier: str = "", nonce: str = "") -> GoogleProfile:
        """The person who obtained ``code``; raises ``GoogleOAuthError``."""
        claims = _claims_of(self._exchange_code(code, redirect_uri, code_verifier))
        self._check(claims, nonce)
        return GoogleProfile(
            id=str(claims["sub"]),
            email=_text(claims.get("email")),
            first_name=_text(claims.get("given_name")),
            last_name=_text(claims.get("family_name")),
            email_verified=str(claims.get("email_verified")).lower() == "true",
        )

    def _exchange_code(self, code: str, redirect_uri: str, code_verifier: str) -> str:
        if not code:
            raise GoogleOAuthError("missing authorization code")
        form = {
            "grant_type": "authorization_code",
            "client_id": self._config.client_id,
            "client_secret": self._config.client_secret,
            "redirect_uri": redirect_uri,
            "code": code,
        }
        if code_verifier:
            form["code_verifier"] = code_verifier
        try:
            # Secrets travel in the body: URLs end up in logs.
            response = self._http.post(TOKEN_URL, data=form)
        except httpx.HTTPError as exc:
            raise GoogleOAuthError(f"token endpoint unreachable: {exc.__class__.__name__}") from exc
        try:
            body = response.json()
        except ValueError as exc:
            raise GoogleOAuthError(f"token endpoint answered non-JSON (HTTP {response.status_code})") from exc
        if response.status_code >= 400 or not isinstance(body, dict) or "error" in body:
            error = str(body.get("error"))[:64] if isinstance(body, dict) else ""
            raise GoogleOAuthError(f"token endpoint error (HTTP {response.status_code}, {error})")
        id_token = str(body.get("id_token") or "")
        if not id_token:
            raise GoogleOAuthError("no ID token in the code exchange")
        return id_token

    def _check(self, claims: Dict[str, Any], nonce: str) -> None:
        if claims.get("iss") not in ISSUERS:
            raise GoogleOAuthError("ID token of another issuer")
        if claims.get("aud") != self._config.client_id:
            raise GoogleOAuthError("ID token of another client")
        if claims.get("azp") not in (None, self._config.client_id):
            raise GoogleOAuthError("ID token authorized for another client")
        expires = claims.get("exp")
        if not isinstance(expires, int) or expires + MAX_CLOCK_SKEW_SECONDS < self._clock():
            raise GoogleOAuthError("expired ID token")
        if nonce and claims.get("nonce") != nonce:
            raise GoogleOAuthError("ID token of another sign-in")
        if not str(claims.get("sub") or "").strip():
            raise GoogleOAuthError("ID token without subject")
