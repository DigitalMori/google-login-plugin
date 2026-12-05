"""Plugin tables (created by the plugin synchronizer, never part of the core models)."""

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String

from app.core.utils import utc_now
from app.db.base import Base


class GoogleLoginIdentityORM(Base):
    """A Google account (the ``sub`` claim) linked to one ZenShop customer account."""

    __tablename__ = "google_login_identities"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    google_id = Column(String(255), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    last_login_at = Column(DateTime, nullable=True)
    # Fingerprint of the account credentials when linked: a password or email change voids the link.
    credential_stamp = Column(String(64), nullable=False)


class GoogleLoginPendingProfileORM(Base):
    """A customer created through Google who stays disabled until the missing data is provided.

    It tells these accounts apart from the ones disabled by the staff, which must never be re-enabled here.
    """

    __tablename__ = "google_login_pending_profiles"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
