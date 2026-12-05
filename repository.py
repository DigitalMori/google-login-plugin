"""Persistence of linked identities and pending sign-ups (no commits: the caller owns the transaction)."""

from datetime import datetime
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.utils import utc_now
from app.plugins.google_login.models import GoogleLoginIdentityORM, GoogleLoginPendingProfileORM


class GoogleIdentityRepository:
    def __init__(self, session: Session):
        self._session = session

    def user_id_for(self, google_id: str) -> Optional[int]:
        row = self._session.query(GoogleLoginIdentityORM).filter_by(google_id=str(google_id)).first()
        return int(row.user_id) if row else None

    def link(self, google_id: str, user_id: int, credential_stamp: str) -> None:
        """Link ``google_id`` to ``user_id``, replacing any previous link of either side."""
        self._session.query(GoogleLoginIdentityORM).filter(
            (GoogleLoginIdentityORM.google_id == str(google_id)) | (GoogleLoginIdentityORM.user_id == user_id)
        ).delete(synchronize_session=False)
        self._session.add(GoogleLoginIdentityORM(
            google_id=str(google_id), user_id=user_id, last_login_at=utc_now(), credential_stamp=credential_stamp,
        ))
        self._session.flush()

    def credential_stamp_of(self, google_id: str) -> Optional[str]:
        row = self._session.query(GoogleLoginIdentityORM).filter_by(google_id=str(google_id)).first()
        return str(row.credential_stamp) if row and row.credential_stamp else None

    def is_linked(self, user_id: int) -> bool:
        return self._session.query(GoogleLoginIdentityORM).filter_by(user_id=user_id).first() is not None

    def touch_login(self, google_id: str, credential_stamp: str) -> None:
        row = self._session.query(GoogleLoginIdentityORM).filter_by(google_id=str(google_id)).first()
        if row:
            row.last_login_at = utc_now()
            row.credential_stamp = credential_stamp

    def unlink_user(self, user_id: int) -> None:
        self._session.query(GoogleLoginIdentityORM).filter_by(user_id=user_id).delete(synchronize_session=False)

class GooglePendingProfileRepository:
    def __init__(self, session: Session):
        self._session = session

    def is_pending(self, user_id: int) -> bool:
        return self._session.query(GoogleLoginPendingProfileORM).filter_by(user_id=user_id).first() is not None

    def created_before(self, cutoff: datetime) -> List[int]:
        rows = self._session.query(GoogleLoginPendingProfileORM.user_id).filter(GoogleLoginPendingProfileORM.created_at < cutoff)
        return [int(row.user_id) for row in rows]

    def add(self, user_id: int) -> None:
        self._session.add(GoogleLoginPendingProfileORM(user_id=user_id))
        self._session.flush()

    def clear(self, user_id: int) -> None:
        self._session.query(GoogleLoginPendingProfileORM).filter_by(user_id=user_id).delete(synchronize_session=False)
