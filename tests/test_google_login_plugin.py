"""Google Login plugin: security primitives, account rules, Google client and the HTTP flow end to end.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/google_login, copy this file into ZenShop/tests/ and run pytest.
"""

import base64
import json
import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.testclient import TestClient

from app.core.collaborators import get_password_hasher
from app.core.rate_limit import login_limiter, two_factor_limiter
from app.core.session_cookies import CUSTOMER_TOKEN_COOKIE
from app.db.models import RoleORM, UserORM
from app.main import app
from app.plugins.google_login.account_linker import AccountResolver, GoogleProfile, ResolutionKind
from app.plugins.google_login.config import (
    AUTO_CREATE_KEY,
    CLIENT_ID_KEY,
    CLIENT_SECRET_KEY,
    CONFIRM_EMAIL_KEY,
    GoogleLoginConfig,
)
from app.plugins.google_login.core_adapter import CoreAccountDirectory
from app.plugins.google_login.google_client import GoogleOAuthError, GoogleOpenIDClient
from app.plugins.google_login.limits import flow_limiter
from app.plugins.google_login.models import GoogleLoginIdentityORM, GoogleLoginPendingProfileORM
from app.plugins.google_login.plugin import GoogleLoginPlugin
from app.plugins.google_login.router import get_oauth_client
from app.plugins.google_login.state import (
    InvalidFlowTokenError,
    OAuthStateCodec,
    PendingLinkCodec,
    pkce_challenge,
    safe_next_path,
)
from tests.conftest import TestingSessionLocal

CLIENT_ID = "1234567890.apps.googleusercontent.com"
CLIENT_SECRET = "google-test-client-secret"
API = "/api/v1/plugins/google_login"
PASSWORD = "Correct-Horse-Battery-9"


# ---------- helpers ----------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class FakeOAuthClient:
    def __init__(self, profile: GoogleProfile, fail: bool = False):
        self.profile = profile
        self.fail = fail

    def authorization_url(
        self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "", nonce: str = "",
    ) -> str:
        self.code_challenge, self.sent_nonce = code_challenge, nonce
        return f"https://accounts.google.com/o/oauth2/v2/auth?state={state}&redirect_uri={redirect_uri}"

    def authenticate(self, code: str, redirect_uri: str, code_verifier: str = "", nonce: str = "") -> GoogleProfile:
        self.code_verifier, self.received_nonce = code_verifier, nonce
        if self.fail:
            raise GoogleOAuthError("refused")
        return self.profile


def _profile(google_id: str, email: Optional[str], first_name: Optional[str] = None,
             last_name: Optional[str] = None, email_verified: bool = True) -> GoogleProfile:
    return GoogleProfile(google_id, email, first_name, last_name, email_verified)


def _set_extra(values: Dict[str, Any]) -> None:
    from app.controllers.settings import SettingsController

    with TestingSessionLocal() as db:
        s = SettingsController(db=db).get_or_create_settings()
        extra = dict(s.extra_settings or {})
        for key, value in values.items():
            if value is None:
                extra.pop(key, None)
            else:
                extra[key] = value
        s.extra_settings = extra
        db.commit()


def _reset_limits() -> None:
    for limiter in (login_limiter, two_factor_limiter, flow_limiter):
        limiter.reset()


@pytest.fixture
def configured():
    _set_extra({CLIENT_ID_KEY: CLIENT_ID, CLIENT_SECRET_KEY: CLIENT_SECRET, AUTO_CREATE_KEY: True, CONFIRM_EMAIL_KEY: True})
    _reset_limits()
    yield
    _set_extra({CLIENT_ID_KEY: None, CLIENT_SECRET_KEY: None, AUTO_CREATE_KEY: None, CONFIRM_EMAIL_KEY: None})
    app.dependency_overrides.pop(get_oauth_client, None)
    _reset_limits()


def _use_profile(profile: GoogleProfile, fail: bool = False) -> "FakeOAuthClient":
    client = FakeOAuthClient(profile, fail=fail)
    app.dependency_overrides[get_oauth_client] = lambda: client
    return client


def _unique_email(prefix: str = "sub") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}@example.com"


def _create_user(email: str, role: str = "customer", two_factor: bool = False) -> int:
    with TestingSessionLocal() as db:
        role_row = db.query(RoleORM).filter_by(name=role).first()
        user = UserORM(
            email=email, first_name="Ada", last_name="Lovelace",
            password=get_password_hasher().hash(PASSWORD),
            role_id=role_row.id if role_row else None, is_active=True, is_2fa_enabled=two_factor,
        )
        db.add(user)
        db.commit()
        return user.id


def _linked_user_id(google_id: str) -> Optional[int]:
    with TestingSessionLocal() as db:
        row = db.query(GoogleLoginIdentityORM).filter_by(google_id=google_id).first()
        return row.user_id if row else None


def _login_round_trip(http: TestClient, next_path: str = "/account") -> httpx.Response:
    start = http.get(f"{API}/start", params={"next": next_path}, follow_redirects=False)
    assert start.status_code == 303
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    return http.get(f"{API}/callback", params={"code": "the-code", "state": state}, follow_redirects=False)


def _fragment(response: httpx.Response) -> Dict[str, str]:
    location = response.headers["location"]
    return {k: v[0] for k, v in parse_qs(urlsplit(location).fragment).items()}


# ---------- redirect policy and flow tokens ----------

@pytest.mark.parametrize("candidate,expected", [
    ("/account", "/account"),
    ("/products?page=2", "/products?page=2"),
    (None, "/"),
    ("", "/"),
    ("https://evil.example/", "/"),
    ("//evil.example/path", "/"),
    ("/\\evil.example", "/"),
    ("javascript:alert(1)", "/"),
    ("account", "/"),
    ("/api/v1/auth/me", "/"),
    ("/backoffice/dashboard", "/"),
    ("/login", "/"),
    ("/LOGIN?x=1", "/"),
    ("/ok\r\nSet-Cookie: x=1", "/"),
    ("/" + "a" * 600, "/"),
])
def test_safe_next_path(candidate, expected):
    assert safe_next_path(candidate) == expected


def test_state_round_trip_returns_next_path():
    codec = OAuthStateCodec()
    issued = codec.issue("/account")
    verified = codec.verify(issued.cookie, issued.state)
    assert verified.next_path == "/account" and pkce_challenge(verified.code_verifier) == issued.code_challenge


def test_state_mismatch_and_missing_cookie_are_rejected():
    codec = OAuthStateCodec()
    issued = codec.issue("/account")
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(issued.cookie, "another-state")
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(None, issued.state)
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(issued.cookie, None)


def test_flow_tokens_cannot_be_swapped():
    link = PendingLinkCodec().issue("g-1", "ada@example.com", "/")
    state = OAuthStateCodec().issue("/")
    with pytest.raises(InvalidFlowTokenError):
        OAuthStateCodec().verify(link, "anything")
    with pytest.raises(InvalidFlowTokenError):
        PendingLinkCodec().read(state.cookie)


def test_flow_tokens_expire():
    codec = PendingLinkCodec()
    token = codec.issue("g-1", "ada@example.com", "/")
    codec.ttl_seconds = -1
    with pytest.raises(InvalidFlowTokenError):
        codec.read(token)


# ---------- account rules ----------

class _Identities:
    def __init__(self, links: Dict[str, int], stamps: Optional[Dict[str, str]] = None):
        self.links = links
        self.stamps = {google_id: "current" for google_id in links} if stamps is None else stamps

    def credential_stamp_of(self, google_id: str) -> Optional[str]:
        return self.stamps.get(google_id)

    def user_id_for(self, google_id: str) -> Optional[int]:
        return self.links.get(google_id)


class _User:
    def __init__(self, id: int, email: str, customer: bool = True, active: bool = True):
        self.id, self.email, self.customer, self.active = id, email, customer, active


class _Accounts:
    def __init__(self, *users: _User):
        self.users = {u.id: u for u in users}

    def credential_stamp(self, user: Any) -> str:
        return "current"

    def get(self, user_id: int) -> Any:
        return self.users.get(user_id)

    def find_by_email(self, email: str) -> Any:
        return next((u for u in self.users.values() if u.email == email), None)

    def is_active_customer(self, user: Any) -> bool:
        return user.customer and user.active

    def is_customer(self, user: Any) -> bool:
        return user.customer


class _Pending:
    def __init__(self, user_ids=()):
        self.user_ids = set(user_ids)

    def is_pending(self, user_id: int) -> bool:
        return user_id in self.user_ids


def _resolve(profile: GoogleProfile, links=None, users=(), auto_create=True, pending=()):
    resolver = AccountResolver(_Identities(links or {}), _Accounts(*users), _Pending(pending), auto_create=auto_create)
    return resolver.resolve(profile)


@pytest.mark.parametrize("links", [{"g-1": 1}, {}])
def test_pending_account_goes_back_to_the_missing_data(links):
    user = _User(1, "a@example.com", active=False)
    result = _resolve(_profile("g-1", "a@example.com"), links, [user], pending=[1])
    assert result.kind is ResolutionKind.COMPLETE_PROFILE


def test_linked_identity_signs_in():
    user = _User(1, "ada@example.com")
    result = _resolve(_profile("g-1", "other@example.com"), links={"g-1": 1}, users=[user])
    assert result.kind is ResolutionKind.SIGN_IN and result.user is user


def test_linked_staff_or_disabled_account_is_refused():
    for user in (_User(1, "a@example.com", customer=False), _User(1, "a@example.com", active=False)):
        assert _resolve(_profile("g-1", "a@example.com"), {"g-1": 1}, [user]).kind is ResolutionKind.REFUSED


def test_missing_email_requires_email():
    assert _resolve(_profile("g-1", None)).kind is ResolutionKind.EMAIL_REQUIRED


def test_existing_email_is_never_linked_automatically():
    user = _User(1, "ada@example.com")
    result = _resolve(_profile("g-1", " Ada@Example.com "), users=[user])
    assert result.kind is ResolutionKind.LINK_REQUIRED and result.user is user


def test_existing_staff_email_is_refused():
    staff = _User(1, "admin@example.com", customer=False)
    assert _resolve(_profile("g-1", "admin@example.com"), users=[staff]).kind is ResolutionKind.REFUSED


def test_unknown_email_creates_or_is_refused_by_setting():
    assert _resolve(_profile("g-1", "new@example.com")).kind is ResolutionKind.CREATE
    refused = _resolve(_profile("g-1", "new@example.com"), auto_create=False)
    assert refused.kind is ResolutionKind.REFUSED and refused.reason == "signup_disabled"


# ---------- Google client ----------

def _id_token(**claims: Any) -> str:
    payload = {
        "iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "g-7", "exp": int(time.time()) + 3600,
        "nonce": "n-1", "email": "ada@example.com", "email_verified": True, "given_name": "Ada", **claims,
    }
    return f"{_b64(b'{}')}.{_b64(json.dumps(payload).encode())}.sig"


def _google_client(handler) -> GoogleOpenIDClient:
    config = GoogleLoginConfig(client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    return GoogleOpenIDClient(config, http=httpx.Client(transport=httpx.MockTransport(handler)))


def _answering(token: str) -> GoogleOpenIDClient:
    return _google_client(lambda r: httpx.Response(200, json={"id_token": token, "access_token": "at"}))


def test_client_exchanges_the_code_in_the_request_body_and_reads_the_profile():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"id_token": _id_token()})

    profile = _google_client(handler).authenticate("the-code", "https://shop/cb", "verifier", "n-1")
    assert (profile.id, profile.email, profile.first_name, profile.last_name, profile.email_verified) == (
        "g-7", "ada@example.com", "Ada", None, True,
    )
    request = seen[0]
    form = parse_qs(request.content.decode())
    assert request.method == "POST" and not request.url.query
    assert form["client_secret"] == [CLIENT_SECRET] and form["code_verifier"] == ["verifier"]
    assert form["grant_type"] == ["authorization_code"] and form["code"] == ["the-code"]


@pytest.mark.parametrize("claims", [
    {"iss": "https://evil.example"}, {"aud": "another-client"}, {"azp": "another-client"},
    {"exp": 1}, {"exp": None}, {"nonce": "other"}, {"sub": ""},
], ids=["issuer", "audience", "authorized-party", "expired", "no-expiry", "nonce", "subject"])
def test_client_rejects_unusable_id_tokens(claims):
    with pytest.raises(GoogleOAuthError):
        _answering(_id_token(**claims)).authenticate("c", "https://shop/cb", nonce="n-1")


@pytest.mark.parametrize("token", ["", "a.b", "a.!!!.c", f"a.{_b64(b'[1]')}.c"])
def test_client_rejects_malformed_id_tokens(token):
    with pytest.raises(GoogleOAuthError):
        _answering(token).authenticate("c", "https://shop/cb")


def test_client_maps_errors_without_leaking_secrets():
    client = _google_client(lambda r: httpx.Response(400, json={"error": "invalid_grant"}))
    with pytest.raises(GoogleOAuthError) as info:
        client.authenticate("c", "https://shop/cb")
    assert CLIENT_SECRET not in str(info.value)


def test_authorization_url_asks_for_consent_again_on_rerequest():
    client = _google_client(lambda r: httpx.Response(500))
    first = parse_qs(urlsplit(client.authorization_url("https://shop/cb", "st", nonce="n-1")).query)
    assert first["client_id"] == [CLIENT_ID] and first["state"] == ["st"] and first["nonce"] == ["n-1"]
    assert first["scope"] == ["openid email profile"] and first["prompt"] == ["select_account"]
    again = parse_qs(urlsplit(client.authorization_url("https://shop/cb", "st", rerequest=True)).query)
    assert again["prompt"] == ["consent select_account"]


# ---------- plugin declaration ----------

def test_plugin_declares_its_capabilities():
    plugin = GoogleLoginPlugin()
    assert plugin.id == "google_login"
    assert GoogleLoginIdentityORM in plugin.get_models()
    assert plugin.get_api_router() is not None
    assert "google_login/templates/storefront.jinja2" in plugin.get_storefront_hooks()["storefront_scripts"]
    keys = {field["key"] for field in plugin.get_extra_settings_schema()}
    assert {CLIENT_ID_KEY, CLIENT_SECRET_KEY, AUTO_CREATE_KEY, CONFIRM_EMAIL_KEY} <= keys


def test_plugin_adds_its_button_to_the_login_page_hook():
    from app.core.plugin_contracts import STOREFRONT_LOGIN_HOOK
    hooks = GoogleLoginPlugin().get_storefront_hooks()
    assert hooks[STOREFRONT_LOGIN_HOOK] == ["google_login/templates/login_hook.jinja2"]
    # The real plugin manager (plugin enabled by default) renders it on /login.
    page = TestClient(app).get("/login")
    assert page.status_code == 200
    assert 'id="googleLoginHook" class="hidden"' in page.text
    assert "/api/v1/plugins/google_login/config" in page.text


def test_app_secret_setting_is_encrypted_and_masked_by_the_core():
    from app.core.security.sensitive import is_sensitive_key
    assert is_sensitive_key(CLIENT_SECRET_KEY)


# ---------- HTTP flow ----------

def test_unconfigured_plugin_hides_the_button_and_refuses_to_start():
    http = TestClient(app)
    assert http.get(f"{API}/config").json()["enabled"] is False
    assert http.get(f"{API}/start", follow_redirects=False).status_code == 404


def test_config_never_exposes_the_secret(configured):
    body = TestClient(app).get(f"{API}/config").json()
    assert body["enabled"] is True
    assert CLIENT_SECRET not in json.dumps(body)


def test_completed_signup_signs_in_without_duplicates_when_google_email_is_trusted(configured):
    _set_extra({CONFIRM_EMAIL_KEY: False})
    email = _unique_email()
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    _use_profile(_profile(google_id, email, "Ada", "Lovelace"))
    http = TestClient(app)

    response = _login_round_trip(http)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/account#")
    assert _fragment(response)["google_login"] == "profile_required"
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 200

    user_id = _linked_user_id(google_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        assert user.email == email and user.role.name == "customer"
        assert user.email_verified_at is not None

    # Second time: the same account, no duplicate.
    again = _login_round_trip(TestClient(app))
    assert _fragment(again)["google_login"] == "session"
    assert _linked_user_id(google_id) == user_id
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 1


def test_callback_with_a_forged_state_is_rejected(configured):
    email = _unique_email()
    _use_profile(_profile("g-forged", email))
    http = TestClient(app)
    http.get(f"{API}/start", follow_redirects=False)
    response = http.get(f"{API}/callback", params={"code": "c", "state": "forged"}, follow_redirects=False)
    assert _fragment(response) == {"google_login": "error", "reason": "expired"}
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 0


def test_start_ignores_an_external_next(configured):
    _use_profile(_profile("g-x", _unique_email()))
    response = _login_round_trip(TestClient(app), next_path="https://evil.example/")
    assert response.headers["location"].startswith("/#")


def test_cancelled_and_failed_google_logins(configured):
    _use_profile(_profile("g-c", _unique_email()), fail=True)
    http = TestClient(app)
    start = http.get(f"{API}/start", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cancelled = http.get(f"{API}/callback", params={"error": "access_denied", "state": state}, follow_redirects=False)
    assert _fragment(cancelled)["google_login"] == "cancelled"

    failed = _login_round_trip(TestClient(app))
    assert _fragment(failed) == {"google_login": "error", "reason": "google"}


def test_existing_account_is_linked_only_with_its_password(configured):
    email = _unique_email("existing")
    user_id = _create_user(email)
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    _use_profile(_profile(google_id, email))
    http = TestClient(app)

    response = _login_round_trip(http)
    assert _fragment(response)["google_login"] == "link_required"
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    assert _linked_user_id(google_id) is None

    wrong = http.post(f"{API}/link", json={"password": "wrong-password"})
    assert wrong.status_code == 401
    assert _linked_user_id(google_id) is None

    ok = http.post(f"{API}/link", json={"password": PASSWORD})
    assert ok.status_code == 200, ok.text
    assert ok.json() == {"status": "session", "next": "/account"}
    assert CUSTOMER_TOKEN_COOKIE in ok.cookies
    assert _linked_user_id(google_id) == user_id


def test_link_without_a_pending_identity_is_rejected(configured):
    response = TestClient(app).post(f"{API}/link", json={"password": PASSWORD})
    assert response.status_code == 400


def test_staff_accounts_can_never_use_google(configured):
    email = _unique_email("staff")
    _create_user(email, role="admin")
    _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", email))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response) == {"google_login": "refused", "reason": "account_not_allowed"}
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies


def test_two_factor_accounts_still_need_their_code(configured):
    email = _unique_email("twofa")
    user_id = _create_user(email, two_factor=True)
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        stamp = CoreAccountDirectory(db).credential_stamp(user)
        db.add(GoogleLoginIdentityORM(google_id=google_id, user_id=user_id, credential_stamp=stamp))
        db.commit()
    _use_profile(_profile(google_id, email))

    response = _login_round_trip(TestClient(app))
    fragment = _fragment(response)
    assert fragment == {"google_login": "two_factor"}  # the pre-auth token stays in an HttpOnly cookie
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies


def test_auto_create_can_be_switched_off(configured):
    _set_extra({AUTO_CREATE_KEY: False})
    email = _unique_email()
    _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", email))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response) == {"google_login": "refused", "reason": "signup_disabled"}
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 0


def test_missing_email_asks_for_it(configured):
    _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", None))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response)["google_login"] == "email_required"


VALID_PROFILE = {"first_name": "Ada", "last_name": "Lovelace", "tax_country": "IT", "tax_id": "RSSMRA80A01H501U"}


def _account(google_id: str):
    user_id = _linked_user_id(google_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        pending = db.query(GoogleLoginPendingProfileORM).filter_by(user_id=user_id).count()
        return user.is_active, user.tax_id, pending


def test_signup_stays_disabled_until_the_missing_data_is_provided(configured):
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    _use_profile(_profile(google_id, _unique_email(), "Ada", None))

    for _ in range(2):  # every login asks again
        http = TestClient(app)
        response = _login_round_trip(http)
        assert _fragment(response) == {"google_login": "profile_required"}
        assert CUSTOMER_TOKEN_COOKIE not in response.cookies
        assert _account(google_id) == (False, None, 1)

    form = http.get(f"{API}/profile").json()
    assert form["first_name"] == "Ada" and form["tax_countries"]
    for invalid in ({"tax_id": ""}, {"tax_id": "WRONG"}, {"last_name": " "}, {"password": "weak"}):
        assert http.post(f"{API}/profile", json={**VALID_PROFILE, **invalid}).status_code == 400
    assert _account(google_id) == (False, None, 1)

    done = http.post(f"{API}/profile", json={**VALID_PROFILE, "password": PASSWORD})
    assert done.status_code == 200, done.text
    assert done.json() == {"status": "session", "next": "/account", "confirm_email": True}
    assert CUSTOMER_TOKEN_COOKIE in done.cookies
    active, tax_id, pending = _account(google_id)
    assert active and tax_id and tax_id != VALID_PROFILE["tax_id"] and pending == 0
    assert _fragment(_login_round_trip(TestClient(app)))["google_login"] == "session"


def test_profile_without_a_pending_signup_is_rejected(configured):
    http = TestClient(app)
    assert http.get(f"{API}/profile").status_code == 410
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 410


def test_stale_signups_are_deleted_after_the_retention_period(configured):
    from datetime import timedelta
    from app.core.utils import utc_now
    from app.plugins.google_login.jobs import purge_stale_signups

    stale, recent, activated = (f"g-{uuid.uuid4().hex[:8]}" for _ in range(3))
    emails = {}
    for google_id in (stale, recent, activated):
        emails[google_id] = _unique_email()
        _use_profile(_profile(google_id, emails[google_id]))
        _login_round_trip(TestClient(app))
    ids = {f: _linked_user_id(f) for f in emails}
    with TestingSessionLocal() as db:
        old = db.query(GoogleLoginPendingProfileORM).filter(
            GoogleLoginPendingProfileORM.user_id.in_([ids[stale], ids[activated]]))
        old.update({"created_at": utc_now() - timedelta(days=31)}, synchronize_session=False)
        db.get(UserORM, ids[activated]).is_active = True
        db.commit()

    assert purge_stale_signups() == [ids[stale]]
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=emails[stale]).count() == 0
        assert db.get(UserORM, ids[recent]) is not None and db.get(UserORM, ids[activated]) is not None
    assert _linked_user_id(stale) is None


def test_plugin_declares_the_purge_job():
    assert [job.name for job in GoogleLoginPlugin().get_background_jobs()] == ["google-login-stale-signups-purge"]


def _completed_account(google_id: str, email: Optional[str] = None) -> int:
    _use_profile(_profile(google_id, email or _unique_email(), "Ada", "Lovelace"))
    http = TestClient(app)
    _login_round_trip(http)
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 200
    return _linked_user_id(google_id)


@pytest.fixture
def sqlite_without_foreign_keys():
    from sqlalchemy import event
    from tests.conftest import test_engine

    def off(connection, *_):
        connection.execute("PRAGMA foreign_keys = OFF")

    event.listen(test_engine, "checkout", off)
    yield
    event.remove(test_engine, "checkout", off)


def test_deleting_an_account_removes_its_google_link(configured, sqlite_without_foreign_keys):
    from app.controllers.user import UserController

    google_id = f"g-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(google_id)
    with TestingSessionLocal() as db:
        UserController(db=db).delete(user_id)
    assert _linked_user_id(google_id) is None


@pytest.mark.parametrize("stamps,expected", [
    ({"g-1": "old"}, ResolutionKind.LINK_REQUIRED),
    ({"g-1": "current"}, ResolutionKind.SIGN_IN),
])
def test_voided_links(stamps, expected):
    resolver = AccountResolver(_Identities({"g-1": 1}, stamps), _Accounts(_User(1, "ada@example.com")), _Pending())
    assert resolver.resolve(_profile("g-1", "ada@example.com")).kind is expected


@pytest.mark.parametrize("users", [(), (_User(1, "ada@example.com"),)], ids=["new", "existing"])
def test_unverified_google_emails_are_refused(users):
    result = _resolve(_profile("g-1", "ada@example.com", email_verified=False), users=users)
    assert result.kind is ResolutionKind.REFUSED and result.reason == "email_unverified"


@pytest.mark.parametrize("field", ["password", "email"])
def test_changing_password_or_email_voids_the_link_until_confirmed(configured, field):
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(google_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        if field == "password":
            user.password = get_password_hasher().hash(PASSWORD)
        else:
            user.password, user.email = get_password_hasher().hash(PASSWORD), _unique_email("moved")
        db.commit()
    http = TestClient(app)
    response = _login_round_trip(http)
    assert _fragment(response)["google_login"] == "link_required"
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    assert http.post(f"{API}/link", json={"password": PASSWORD}).json()["status"] == "session"
    assert _fragment(_login_round_trip(TestClient(app)))["google_login"] == "session"


def test_customer_can_unlink_google(configured):
    from tests.conftest import make_auth_headers

    google_id = f"g-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(google_id)
    assert TestClient(app).get(f"{API}/account").status_code == 401
    http = TestClient(app, headers=make_auth_headers("customer", user_id=user_id))
    assert http.get(f"{API}/account").json() == {"linked": True}
    assert http.delete(f"{API}/account").json() == {"linked": False}
    assert _linked_user_id(google_id) is None


def test_account_page_offers_to_unlink():
    from app.core.plugin_contracts import STOREFRONT_PROFILE_HOOK

    assert GoogleLoginPlugin().get_storefront_hooks()[STOREFRONT_PROFILE_HOOK] == ["google_login/templates/profile_hook.jinja2"]


def _totp_account(email: str) -> str:
    """Give the account a real TOTP secret; returns it."""
    from app.core.security.crypto import encrypt_field
    from app.core.totp import generate_totp_secret

    secret = generate_totp_secret()
    with TestingSessionLocal() as db:
        user = db.query(UserORM).filter_by(email=email).one()
        user.totp_secret = encrypt_field(secret)
        db.commit()
    return secret


@pytest.fixture
def sent_emails(monkeypatch):
    from app.services.email.models import EmailResult

    sent = []

    class _Service:
        def send(self, message):
            sent.append(message)
            return EmailResult(success=True)

    monkeypatch.setattr("app.plugins.google_login.core_adapter.get_email_service", lambda db=None: _Service())
    return sent


def test_link_waits_for_the_second_factor_and_warns_the_owner(configured, sent_emails):
    from app.core.totp import get_totp_code
    from app.db.models import AuditLogORM

    email = _unique_email("tfa-link")
    user_id = _create_user(email, two_factor=True)
    secret = _totp_account(email)
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    _use_profile(_profile(google_id, email))
    http = TestClient(app)
    _login_round_trip(http)

    step = http.post(f"{API}/link", json={"password": PASSWORD})
    assert step.json() == {"status": "two_factor", "next": "/account"}
    assert _linked_user_id(google_id) is None and not sent_emails

    assert http.post(f"{API}/two-factor", json={"code": "000000x"}).status_code == 400
    assert _linked_user_id(google_id) is None
    done = http.post(f"{API}/two-factor", json={"code": get_totp_code(secret)})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "session" and CUSTOMER_TOKEN_COOKIE in done.cookies
    assert _linked_user_id(google_id) == user_id
    assert [m.to for m in sent_emails] == [email]
    with TestingSessionLocal() as db:
        assert db.query(AuditLogORM).filter_by(user_id=user_id, action="google_login.link").count() == 1


def test_second_factor_without_a_pending_sign_in_is_rejected(configured):
    assert TestClient(app).post(f"{API}/two-factor", json={"code": "123456"}).status_code == 410


def test_new_signups_must_confirm_their_email_before_ordering(configured):
    google_id = f"g-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(google_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        assert user.is_active and user.email_verified_at is None
        assert user.email_verification_token and user.email_verification_pending_since
    assert _fragment(_login_round_trip(TestClient(app)))["google_login"] == "session"


def test_staff_can_block_a_pending_signup(configured):
    from app.controllers.user import UserController
    from app.schemas.user import UserUpdate

    google_id = f"g-{uuid.uuid4().hex[:8]}"
    _use_profile(_profile(google_id, _unique_email()))
    http = TestClient(app)
    _login_round_trip(http)
    with TestingSessionLocal() as db:
        UserController(db=db).update(_linked_user_id(google_id), UserUpdate(is_active=False), require_current_password=False)
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 410
    assert _fragment(_login_round_trip(TestClient(app))) == {"google_login": "refused", "reason": "account_not_allowed"}


def test_login_round_trips_are_rate_limited(configured):
    _use_profile(_profile("g-rate", _unique_email()), fail=True)
    http = TestClient(app)
    codes = [http.get(f"{API}/start", follow_redirects=False).status_code for _ in range(flow_limiter.current_limit + 1)]
    assert codes[0] == 303 and codes[-1] == 429


def test_client_closes_only_its_own_connections():
    config = GoogleLoginConfig(client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    own, shared = GoogleOpenIDClient(config), httpx.Client()
    own.close()
    GoogleOpenIDClient(config, http=shared).close()
    assert own._http.is_closed and not shared.is_closed


def test_the_code_is_exchanged_with_its_pkce_verifier_and_the_callback_works_once(configured):
    client = _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", _unique_email()))
    http = TestClient(app)
    start = http.get(f"{API}/start", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cookie = http.cookies.get("zenshop_google_login_state")
    params = {"code": "c", "state": state}
    assert _fragment(http.get(f"{API}/callback", params=params, follow_redirects=False))["google_login"] == "profile_required"
    assert pkce_challenge(client.code_verifier) == client.code_challenge
    assert client.received_nonce and client.received_nonce == client.sent_nonce
    replay = TestClient(app, cookies={"zenshop_google_login_state": cookie})
    assert _fragment(replay.get(f"{API}/callback", params=params, follow_redirects=False))["reason"] == "expired"


def test_a_pending_link_is_used_once(configured):
    email = _unique_email("once")
    _create_user(email)
    _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", email))
    http = TestClient(app)
    _login_round_trip(http)
    cookie = http.cookies.get("zenshop_google_login_link")
    assert http.post(f"{API}/link", json={"password": PASSWORD}).status_code == 200
    replay = TestClient(app, cookies={"zenshop_google_login_link": cookie})
    assert replay.post(f"{API}/link", json={"password": PASSWORD}).status_code == 400


def test_link_asks_for_the_captcha_on_the_plugin_page(configured):
    from types import SimpleNamespace
    from app.core.exceptions import DomainValidationError
    from app.routes.captcha import get_captcha_service

    class _Captcha:
        def widget_for(self, action):
            return SimpleNamespace()

        def verify(self, action, token, remote_ip=None):
            if token != "solved":
                raise DomainValidationError("captcha")

    app.dependency_overrides[get_captcha_service] = lambda: _Captcha()
    try:
        email = _unique_email("captcha")
        _create_user(email)
        _use_profile(_profile(f"g-{uuid.uuid4().hex[:8]}", email))
        http = TestClient(app)
        assert _login_round_trip(http).headers["location"] == f"{API}/link-page"
        page = http.get(f"{API}/link-page")
        assert page.status_code == 200 and 'id="googleLinkForm"' in page.text
        assert http.post(f"{API}/link", json={"password": PASSWORD}).status_code == 400
        solved = http.post(f"{API}/link", json={"password": PASSWORD}, headers={"X-Captcha-Token": "solved"})
        assert solved.status_code == 200, solved.text
    finally:
        app.dependency_overrides.pop(get_captcha_service, None)


def test_a_non_ascii_state_is_rejected_not_a_crash(configured):
    codec = OAuthStateCodec()
    issued = codec.issue("/account")
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(issued.cookie, "é" * 8)          # hmac.compare_digest raises TypeError on non-ASCII text
    http = TestClient(app)
    http.get(f"{API}/start", follow_redirects=False)
    response = http.get(f"{API}/callback", params={"code": "c", "state": "é"}, follow_redirects=False)
    assert response.status_code in (302, 303, 307)
    assert _fragment(response)["google_login"] == "error"
