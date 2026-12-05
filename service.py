"""Application services of the plugin: the login round trip, the sign-up completion and the account link.

They orchestrate the collaborators through small interfaces (DIP): the Google client, the account
resolver rules, the identity store and the core adapter are all injected.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Optional, Protocol

from app.core.utils import normalize_email
from app.schemas.auth import TokenResponse
from app.plugins.google_login.account_linker import (
    AccountResolver,
    GoogleProfile,
    IAccountDirectory,
    ResolutionKind,
)
from app.plugins.google_login.google_client import IGoogleOAuthClient
from app.plugins.google_login.profile import ProfileData, ProfileRules
from app.plugins.google_login.state import (
    PendingLink,
    PendingLinkCodec,
    PendingProfileCodec,
    PendingSecondFactor,
    PendingSignup,
    TwoFactorCodec,
)


class OutcomeKind(str, Enum):
    SESSION = "session"
    TWO_FACTOR = "two_factor"
    PASSWORD_CHANGE = "password_change"
    LINK_REQUIRED = "link_required"
    PROFILE_REQUIRED = "profile_required"
    EMAIL_REQUIRED = "email_required"
    REFUSED = "refused"


@dataclass(frozen=True)
class LoginOutcome:
    kind: OutcomeKind
    token: Optional[TokenResponse] = None
    pending_link: Optional[str] = None
    pending_profile: Optional[str] = None
    pending_two_factor: Optional[str] = None
    reason: str = ""


class IIdentityStore(Protocol):
    def user_id_for(self, google_id: str) -> Optional[int]: ...

    def credential_stamp_of(self, google_id: str) -> Optional[str]: ...

    def link(self, google_id: str, user_id: int, credential_stamp: str) -> None: ...

    def touch_login(self, google_id: str, credential_stamp: str) -> None: ...


class IAccountRegistry(IAccountDirectory, Protocol):
    def create_customer(self, profile: GoogleProfile) -> Any:
        """A new customer account, disabled until ``activate``."""
        ...

    def activate(self, user: Any) -> None: ...

    def require_email_confirmation(self, user: Any) -> str:
        """Mark the address as unconfirmed; returns the token of the link to email."""
        ...

    def apply_profile(self, user: Any, data: ProfileData) -> None: ...

    def announce_registration(self, user: Any, verify_token: Optional[str] = None) -> None: ...


class IPendingProfiles(Protocol):
    def is_pending(self, user_id: int) -> bool: ...

    def add(self, user_id: int) -> None: ...

    def clear(self, user_id: int) -> None: ...


class ILinkEvents(Protocol):
    def record(self, user_id: int, action: str) -> None:
        """Audit entry, part of the current transaction."""
        ...

    def announce_linked(self, user: Any) -> None:
        """Tell the customer (call after the commit)."""
        ...


class ISessionStarter(Protocol):
    def start(self, user: Any) -> TokenResponse: ...


def outcome_for_token(token: TokenResponse) -> LoginOutcome:
    """What the browser has to do next with a core TokenResponse."""
    if token.requires_password_change:
        return LoginOutcome(OutcomeKind.PASSWORD_CHANGE)
    if token.requires_2fa:
        return LoginOutcome(OutcomeKind.TWO_FACTOR, token=token)
    return LoginOutcome(OutcomeKind.SESSION, token=token)


class SignupActivation:
    """The end of a sign-up, whichever step it comes from: activate, ask to confirm the email if the store
    wants it, commit and announce the new customer."""

    def __init__(self, accounts: IAccountRegistry, commit: Callable[[], None], confirm_email: bool = True):
        self._accounts = accounts
        self._commit = commit
        self._confirm_email = confirm_email

    def __call__(self, user: Any) -> None:
        self._accounts.activate(user)
        token = self._accounts.require_email_confirmation(user) if self._confirm_email else None
        self._commit()
        self._accounts.announce_registration(user, token)


class GoogleLoginService:
    def __init__(
        self,
        oauth: IGoogleOAuthClient,
        identities: IIdentityStore,
        accounts: IAccountRegistry,
        sessions: ISessionStarter,
        links: PendingLinkCodec,
        commit: Callable[[], None],
        pending: IPendingProfiles,
        signups: PendingProfileCodec,
        rules: ProfileRules,
        events: "ILinkEvents",
        second_factors: TwoFactorCodec,
        activate: SignupActivation,
        auto_create: bool = True,
    ):
        self._oauth = oauth
        self._identities = identities
        self._accounts = accounts
        self._sessions = sessions
        self._links = links
        self._commit = commit
        self._pending = pending
        self._signups = signups
        self._rules = rules
        self._events = events
        self._second_factors = second_factors
        self._activate = activate
        self._resolver = AccountResolver(identities, accounts, pending, auto_create=auto_create)

    def complete(self, code: str, redirect_uri: str, next_path: str, code_verifier: str = "", nonce: str = "") -> LoginOutcome:
        """Finish the OAuth round trip. Raises ``GoogleOAuthError`` when Google does not confirm the user."""
        profile = self._oauth.authenticate(code, redirect_uri, code_verifier, nonce)
        resolution = self._resolver.resolve(profile)

        if resolution.kind is ResolutionKind.SIGN_IN:
            self._identities.touch_login(profile.id, self._accounts.credential_stamp(resolution.user))
            self._pending.clear(resolution.user.id)  # activated by the staff in the meantime
            self._commit()
            return self._outcome(self._sessions.start(resolution.user), next_path)

        if resolution.kind is ResolutionKind.CREATE:
            user = self._accounts.create_customer(profile)
            self._link(profile.id, user)
            if not self._rules.is_complete(user):
                self._pending.add(user.id)
                return self._ask_profile(profile.id, user.id, next_path)
            self._activate(user)
            return outcome_for_token(self._sessions.start(user))

        if resolution.kind is ResolutionKind.COMPLETE_PROFILE:
            self._link(profile.id, resolution.user)
            return self._ask_profile(profile.id, resolution.user.id, next_path)

        if resolution.kind is ResolutionKind.LINK_REQUIRED:
            # The account's own address: a voided link may belong to an account that changed it.
            pending = self._links.issue(profile.id, normalize_email(resolution.user.email), next_path)
            return LoginOutcome(OutcomeKind.LINK_REQUIRED, pending_link=pending)

        if resolution.kind is ResolutionKind.EMAIL_REQUIRED:
            return LoginOutcome(OutcomeKind.EMAIL_REQUIRED, reason=resolution.reason)
        return LoginOutcome(OutcomeKind.REFUSED, reason=resolution.reason)

    def _link(self, google_id: str, user: Any) -> None:
        self._identities.link(google_id, user.id, self._accounts.credential_stamp(user))

    def _ask_profile(self, google_id: str, user_id: int, next_path: str) -> LoginOutcome:
        self._commit()
        token = self._signups.issue(google_id, user_id, next_path)
        return LoginOutcome(OutcomeKind.PROFILE_REQUIRED, pending_profile=token)

    def link_confirmed(self, pending: PendingLink, password_check: TokenResponse) -> LoginOutcome:
        """The core login accepted the customer's password: link, unless a second step is still due."""
        user = self._accounts.find_by_email(pending.email)
        if user is None or not self._accounts.is_active_customer(user):
            return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
        if password_check.requires_password_change:
            return outcome_for_token(password_check)  # linked at a later sign-in, with the new password
        if password_check.requires_2fa:
            return self._outcome(password_check, pending.next_path, pending.google_id, user.id)
        self._link_existing(pending.google_id, user)
        return outcome_for_token(password_check)

    def second_factor_confirmed(self, pending: PendingSecondFactor, verified: TokenResponse) -> LoginOutcome:
        """The core accepted the code: create the link that was waiting for it, if any."""
        if pending.google_id and not verified.requires_password_change:
            user = self._accounts.get(pending.user_id)
            if user is None or not self._accounts.is_active_customer(user):
                return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
            self._link_existing(pending.google_id, user)
        return outcome_for_token(verified)

    def _link_existing(self, google_id: str, user: Any) -> None:
        """Link an account that existed before: traced and announced to its owner."""
        self._link(google_id, user)
        self._events.record(user.id, "google_login.link")
        self._commit()
        self._events.announce_linked(user)

    def _outcome(self, token: TokenResponse, next_path: str, google_id: str = "", user_id: int = 0) -> LoginOutcome:
        outcome = outcome_for_token(token)
        if outcome.kind is not OutcomeKind.TWO_FACTOR:
            return outcome
        sealed = self._second_factors.issue(token.pre_auth_token or "", next_path, google_id, user_id)
        return LoginOutcome(OutcomeKind.TWO_FACTOR, pending_two_factor=sealed)


class SignupUnavailableError(ValueError):
    """The pending sign-up no longer exists (completed, unlinked or taken over by the staff)."""


class ProfileCompletionService:
    """Second step of a Google sign-up: store the missing data, then activate and sign in."""

    def __init__(
        self,
        identities: IIdentityStore,
        accounts: IAccountRegistry,
        pending: IPendingProfiles,
        sessions: ISessionStarter,
        rules: ProfileRules,
        activate: SignupActivation,
    ):
        self._identities = identities
        self._accounts = accounts
        self._pending = pending
        self._sessions = sessions
        self._rules = rules
        self._activate = activate

    def account(self, signup: PendingSignup) -> Any:
        """The account waiting for its data; raises ``SignupUnavailableError``."""
        user = None
        if self._identities.user_id_for(signup.google_id) == signup.user_id:
            user = self._accounts.get(signup.user_id)
        if (
            user is None
            or not self._accounts.is_customer(user)
            or user.is_active
            or not self._pending.is_pending(user.id)
        ):
            raise SignupUnavailableError("no pending sign-up")
        return user

    def complete(self, signup: PendingSignup, data: ProfileData) -> LoginOutcome:
        user = self.account(signup)
        self._accounts.apply_profile(user, self._rules.check(data))
        self._pending.clear(user.id)
        self._identities.touch_login(signup.google_id, self._accounts.credential_stamp(user))
        self._activate(user)
        return outcome_for_token(self._sessions.start(user))


class AccountLinkService:
    """The signed-in customer's own view of the Google link."""

    def __init__(self, identities: Any, events: "ILinkEvents", commit: Callable[[], None]):
        self._identities = identities
        self._events = events
        self._commit = commit

    def is_linked(self, user_id: int) -> bool:
        return self._identities.is_linked(user_id)

    def unlink(self, user_id: int) -> None:
        if not self._identities.is_linked(user_id):
            return
        self._identities.unlink_user(user_id)
        self._events.record(user_id, "google_login.unlink")
        self._commit()
