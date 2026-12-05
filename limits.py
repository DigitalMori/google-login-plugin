"""Request budgets per client address (core limiter: shared between workers)."""

from app.core.rate_limit import InMemoryRateLimiter

# Each login round trip makes the server call Google: a person needs only a few per minute.
flow_limiter = InMemoryRateLimiter(requests_limit=20, window_seconds=60, name="google_login_flow")
