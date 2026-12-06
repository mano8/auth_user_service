"""
core.redis_db

This module provides Redis-backed utilities for:
1. API rate limiting using a fixed window algorithm.
2. JWT session and revocation management.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Final, Optional, cast

from redis import Redis

from auth_sdk_m8.schemas.base import Period

# One Lua script charges every fixed-window counter (S1B, N47). For each key it
# first creates the key **with** its TTL (``SET … PX … NX``), then increments
# it: ``INCR`` keeps an existing TTL, and a script that fails partway does not
# roll back its earlier writes, so this order means a key never exists without
# its TTL. The previous shape — ``INCR``, then ``EXPIRE`` on the first hit — was
# two round trips: a crash or a Redis error between them left a counter with no
# TTL, a permanent lockout. ``PTTL == -1`` also repairs a key that the old shape
# already left without a TTL. Run with ``EVAL``: the maintained compose ACLs
# grant ``+eval`` (refresh rotation uses it) but not ``EVALSHA``/``SCRIPT``.
_INCR_WITH_TTL_SCRIPT: Final[str] = """
local counts = {}
for i, key in ipairs(KEYS) do
  local ttl_ms = tonumber(ARGV[i])
  redis.call('SET', key, '0', 'PX', ttl_ms, 'NX')
  if redis.call('PTTL', key) == -1 then
    redis.call('PEXPIRE', key, ttl_ms)
  end
  counts[i] = redis.call('INCR', key)
end
return counts
"""


def incr_with_ttl(client: Redis, charges: Sequence[tuple[str, int]]) -> list[int]:
    """Increment every ``(key, ttl_seconds)`` counter atomically; return the counts.

    All keys are charged in one script call, so a caller that needs several
    windows (per actor **and** per IP) sees them advance together. A new key is
    created with its TTL before it is incremented, so no failure can leave a
    counter without an expiry (N47).
    """
    if not charges:
        raise ValueError("incr_with_ttl needs at least one key")
    keys: list[str] = []
    ttls_ms: list[str] = []
    for key, ttl_seconds in charges:
        if ttl_seconds <= 0:
            raise ValueError("incr_with_ttl needs a positive TTL")
        keys.append(key)
        ttls_ms.append(str(ttl_seconds * 1000))
    result = cast(
        list[int],
        client.eval(_INCR_WITH_TTL_SCRIPT, len(keys), *keys, *ttls_ms),
    )
    counts = [int(count) for count in result]
    if len(counts) != len(keys):
        raise RuntimeError("incr_with_ttl: Redis returned an unexpected reply")
    return counts


@dataclass
class RateLimitResult:
    """Result of a rate limit enforcement check."""

    allowed: bool
    exceeded_period: Optional[Period] = None
    limit: Optional[int] = None
    remaining: Optional[int] = None
    reset_at: Optional[datetime] = None
    headers: dict = field(default_factory=dict)


class RedisRateLimiter:
    """Fixed-window API rate limiter backed by Redis."""

    # Bucket timestamp format per period — each window maps to exactly one key.
    # Using full-minute format for ALL periods was the previous bug: HOUR/DAY
    # created a new key every minute instead of accumulating in one window.
    _BUCKET_FORMAT: Final[dict[Period, str]] = {
        Period.MINUTE: "%Y%m%d%H%M",
        Period.HOUR: "%Y%m%d%H",
        Period.DAY: "%Y%m%d",
        Period.MONTH: "%Y%m",
    }

    _EXPIRATION_SECONDS: Final[dict[Period, int]] = {
        Period.MINUTE: 60,
        Period.HOUR: 3600,
        Period.DAY: 86400,
        Period.MONTH: 32 * 86400,  # 32 days — covers any calendar month
    }

    def __init__(self, client: Redis) -> None:
        """Initialize the RedisRateLimiter.

        Args:
            client: Redis client instance.
        """
        self.client = client

    def _key(self, api_key_id: uuid.UUID, period: Period) -> str:
        """Construct the Redis key for this api_key + period + current bucket."""
        bucket = datetime.now(timezone.utc).strftime(self._BUCKET_FORMAT[period])
        return f"rate:api:{api_key_id}:{period.value}:{bucket}"

    def _reset_at(self, period: Period) -> datetime:
        """Return the UTC datetime when the current window resets."""
        now = datetime.now(timezone.utc)
        if period == Period.MINUTE:
            return now.replace(second=0, microsecond=0) + timedelta(minutes=1)
        if period == Period.HOUR:
            return now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        if period == Period.DAY:
            return now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(
                days=1
            )
        # MONTH: first second of next month
        if now.month == 12:
            return now.replace(
                year=now.year + 1,
                month=1,
                day=1,
                hour=0,
                minute=0,
                second=0,
                microsecond=0,
            )
        return now.replace(
            month=now.month + 1, day=1, hour=0, minute=0, second=0, microsecond=0
        )

    def _increment(self, api_key_id: uuid.UUID, period: Period) -> int:
        """Atomically increment the window counter and set TTL on first call.

        Uses a pipeline so INCR + EXPIRE are issued together — avoids the
        race where a crash between the two calls leaves a key with no TTL.
        """
        key = self._key(api_key_id, period)
        ttl = self._EXPIRATION_SECONDS[period]
        with self.client.pipeline() as pipe:
            pipe.incr(key)
            pipe.expire(key, ttl)
            count, _ = pipe.execute()
        return count

    def check_and_increment(
        self, api_key_id: uuid.UUID, limit: int, period: Period
    ) -> RateLimitResult:
        """Increment the counter for one period and return the result.

        Increments checks_total before branching so the ratio
        allowed / checks_total remains well-defined even on exception paths.
        """
        count = self._increment(api_key_id, period)
        reset_at = self._reset_at(period)
        remaining = max(0, limit - count)
        allowed = count <= limit
        return RateLimitResult(
            allowed=allowed,
            exceeded_period=None if allowed else period,
            limit=limit,
            remaining=remaining,
            reset_at=reset_at,
        )

    def check_all_limits(
        self, api_key_id: uuid.UUID, limits: list[tuple[Period, int]]
    ) -> RateLimitResult:
        """Enforce all configured rate limit windows in order (MINUTE first).

        Stops at the first exceeded window. Returns the tightest window's
        result when all pass (useful for response header population).

        Callers must increment the checks_total metric BEFORE calling this.

        Args:
            api_key_id: The API key being rate-checked.
            limits: List of (Period, max_requests) tuples, ordered from
                    finest to coarsest granularity.

        Returns:
            RateLimitResult with allowed=True if all windows pass.
        """
        first_result: Optional[RateLimitResult] = None
        for period, max_requests in limits:
            result = self.check_and_increment(api_key_id, max_requests, period)
            if first_result is None:
                first_result = result
            if not result.allowed:
                return result
        return first_result or RateLimitResult(allowed=True)


class OAuthSessionStore:
    """Unified OAuth session store per state token.

    Replaces the old PKCEStore. Stores a JSON payload per OAuth state key:
    {pkce_verifier, redirect_target, code_challenge, created_at, flow}.

    Uses get()+delete() — NOT GETDEL — so that transient Google exchange
    failures do not permanently destroy the session. The 10-minute TTL acts
    as the automatic expiry; explicit delete() is called only on success.

    Requires Redis >= 6.2 (existing project-wide hard dependency).
    """

    PREFIX: Final[str] = "oauth_session:"
    TTL: Final[timedelta] = timedelta(minutes=10)

    def __init__(self, client: Redis) -> None:
        self.client = client

    def store(self, state: str, payload: str) -> None:
        """Store the session JSON payload for *state* with a 10-min TTL."""
        self.client.setex(self.PREFIX + state, self.TTL, payload)

    def get(self, state: str) -> Optional[str]:
        """Read session without consuming — used for CSRF validation."""
        result = cast(Optional[str | bytes], self.client.get(self.PREFIX + state))
        if isinstance(result, bytes):
            return result.decode("utf-8")
        return result

    def delete(self, state: str) -> None:
        """Consume session after successful exchange — called only on auth success."""
        self.client.delete(self.PREFIX + state)


class AuthCodeStore:
    """One-time auth code bridge for the native-app OAuth flow.

    Stores a versioned JSON payload under a UUID key with a 60s TTL.
    Uses GETDEL for atomic single-use replay protection — requires Redis >= 6.2.
    The code_challenge from OAuthSessionStore is carried in this payload so that
    /exchange/ can verify the extension's code_verifier without an extra lookup.
    """

    PREFIX: Final[str] = "auth_code:"
    TTL: Final[timedelta] = timedelta(seconds=60)

    def __init__(self, client: Redis) -> None:
        self.client = client

    def store(self, code: str, payload: str) -> None:
        """Store the auth code payload with a 60s TTL."""
        self.client.setex(self.PREFIX + code, self.TTL, payload)

    def pop(self, code: str) -> Optional[str]:
        """Atomically retrieve and delete — prevents replay under concurrent requests."""
        result = cast(Optional[str | bytes], self.client.getdel(self.PREFIX + code))
        if isinstance(result, bytes):
            return result.decode("utf-8")
        return result


class LoginRateLimiter:
    """
    Fixed-window login attempt limiter keyed by email address.

    Blocks credential-stuffing / brute-force on a per-account basis.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 5
    DEFAULT_WINDOW_SECONDS: Final[int] = 900  # 15 minutes
    PREFIX: Final[str] = "login:attempts:"
    MAX_ID_LEN: Final[int] = 255

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, identifier: str) -> str:
        # Strip control chars (including CRLF) and cap length to prevent
        # Redis key namespace pollution and memory exhaustion attacks.
        safe = "".join(c for c in identifier if c.isprintable())
        return f"{self.PREFIX}{safe[: self.MAX_ID_LEN]}"

    def is_allowed(self, identifier: str) -> bool:
        """
        Increment the attempt counter and return True if still within limit.

        The key is created with its window TTL in the same script
        (:func:`incr_with_ttl`), so the window is always self-cleaning.
        """
        (count,) = incr_with_ttl(
            self.client, [(self._key(identifier), self.window_seconds)]
        )
        return count <= self.max_requests

    def reset(self, identifier: str) -> None:
        """Clear the counter after a successful login."""
        self.client.delete(self._key(identifier))


class LoginIpRateLimiter:
    """Coarse fixed-window login limiter keyed by client IP.

    Complements :class:`LoginRateLimiter` (per-email): a credential-spray that
    rotates the username on every request never trips the per-email counter,
    but still originates from a bounded set of source IPs. This caps total
    login attempts per IP across *all* accounts. The default threshold is
    deliberately higher than the per-email limit so shared NAT / office egress
    IPs are not throttled under normal use.

    Unlike the per-email counter, this one is **not** reset on a successful
    login — otherwise an attacker could clear the IP window by interleaving a
    single valid credential.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 50
    DEFAULT_WINDOW_SECONDS: Final[int] = 900  # 15 minutes
    PREFIX: Final[str] = "login:ip:"
    MAX_ID_LEN: Final[int] = 45  # covers IPv4 + IPv6 + port

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, ip: str) -> str:
        # Strip control chars (including CRLF) and cap length to prevent
        # Redis key namespace pollution / memory exhaustion.
        safe = "".join(c for c in ip if c.isprintable())
        return f"{self.PREFIX}{safe[: self.MAX_ID_LEN]}"

    def is_allowed(self, ip: str) -> bool:
        """Increment the per-IP counter and return True if still within limit."""
        (count,) = incr_with_ttl(self.client, [(self._key(ip), self.window_seconds)])
        return count <= self.max_requests


class RefreshRateLimiter:
    """Fixed-window refresh attempt limiter keyed by user ID.

    Limits the rate of token rotation to prevent session integrity denial (C2):
    an attacker holding a captured refresh token cannot spam rotations to
    force continuous session revocation for the victim.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 10
    DEFAULT_WINDOW_SECONDS: Final[int] = 300  # 5 minutes
    PREFIX: Final[str] = "refresh:attempts:"

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, user_id: str) -> str:
        return f"{self.PREFIX}{user_id}"

    def is_allowed(self, user_id: str) -> bool:
        """Increment the rotation counter and return True if still within limit.

        Counts successful and failed rotations alike — the goal is to bound
        the request rate, not just reject bad tokens.
        """
        (count,) = incr_with_ttl(
            self.client, [(self._key(user_id), self.window_seconds)]
        )
        return count <= self.max_requests


class ExchangeRateLimiter:
    """Fixed-window rate limiter for the /exchange/ endpoint, keyed by client IP.

    Prevents Redis amplification from spammed invalid-code probing requests.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 10
    DEFAULT_WINDOW_SECONDS: Final[int] = 60
    PREFIX: Final[str] = "exchange:attempts:"
    MAX_ID_LEN: Final[int] = 45  # covers IPv4 + IPv6 + port

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, ip: str) -> str:
        safe = "".join(c for c in ip if c.isprintable())
        return f"{self.PREFIX}{safe[: self.MAX_ID_LEN]}"

    def is_allowed(self, ip: str) -> bool:
        """Increment attempt counter and return True if still within limit."""
        (count,) = incr_with_ttl(self.client, [(self._key(ip), self.window_seconds)])
        return count <= self.max_requests


class SuperuserProbeRateLimiter:
    """Fixed-window limiter for ``GET /security/superuser-probe``, keyed by user ID.

    The probe is authenticated (canonical superuser guard) rather than
    anonymous, so unlike the login/exchange limiters it keys on the caller's
    user ID instead of an IP address. Bounds how often the security-harness
    canary — or a caller holding a genuinely valid superuser token — can be
    exercised.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 30
    DEFAULT_WINDOW_SECONDS: Final[int] = 60
    PREFIX: Final[str] = "security:superuser_probe:"

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, user_id: str) -> str:
        return f"{self.PREFIX}{user_id}"

    def is_allowed(self, user_id: str) -> bool:
        """Increment the per-user counter and return True if still within limit."""
        (count,) = incr_with_ttl(
            self.client, [(self._key(user_id), self.window_seconds)]
        )
        return count <= self.max_requests


class AuditLogRateLimiter:
    """Fixed-window limiter for ``GET /security/audit-log``, keyed by user ID.

    Mirrors :class:`SuperuserProbeRateLimiter`: the route is authenticated
    (admin/superadmin guard) rather than anonymous, so it keys on the caller's
    user ID. Its ``security:`` prefix is already covered by every maintained
    compose example's ``~security:*`` ACL pattern, so no ACL change is needed.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 30
    DEFAULT_WINDOW_SECONDS: Final[int] = 60
    PREFIX: Final[str] = "security:audit_log:"

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, user_id: str) -> str:
        return f"{self.PREFIX}{user_id}"

    def is_allowed(self, user_id: str) -> bool:
        """Increment the per-user counter and return True if still within limit."""
        (count,) = incr_with_ttl(
            self.client, [(self._key(user_id), self.window_seconds)]
        )
        return count <= self.max_requests


class AuditPurgeRateLimiter:
    """Fixed-window limiter for ``POST /security/audit-log/purge``, keyed by user ID.

    Mirrors :class:`AuditLogRateLimiter`: the route is authenticated (canonical
    superadmin guard) rather than anonymous, so it keys on the caller's user ID.
    Deliberately tighter than the read-only audit-log limiter — this is a
    mutating maintenance action. Its ``security:`` prefix is already covered by
    every maintained compose example's ``~security:*`` ACL pattern, so no ACL
    change is needed.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 10
    DEFAULT_WINDOW_SECONDS: Final[int] = 60
    PREFIX: Final[str] = "security:audit_purge:"

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, user_id: str) -> str:
        return f"{self.PREFIX}{user_id}"

    def is_allowed(self, user_id: str) -> bool:
        """Increment the per-user counter and return True if still within limit."""
        (count,) = incr_with_ttl(
            self.client, [(self._key(user_id), self.window_seconds)]
        )
        return count <= self.max_requests


class ApiKeyPurgeRateLimiter:
    """Fixed-window limiter for ``POST /security/api-keys/purge``, keyed by user ID.

    Mirrors :class:`AuditPurgeRateLimiter`: the route is authenticated (canonical
    superadmin guard) rather than anonymous, so it keys on the caller's user ID.
    A mutating maintenance action, so it is deliberately tighter than a
    read-only limiter. Its ``security:`` prefix is already covered by every
    maintained compose example's ``~security:*`` ACL pattern, so no ACL change
    is needed.
    """

    DEFAULT_MAX_REQUESTS: Final[int] = 10
    DEFAULT_WINDOW_SECONDS: Final[int] = 60
    PREFIX: Final[str] = "security:api_key_purge:"

    def __init__(
        self,
        client: Redis,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.client = client
        self.max_requests = max_requests
        self.window_seconds = window_seconds

    def _key(self, user_id: str) -> str:
        return f"{self.PREFIX}{user_id}"

    def is_allowed(self, user_id: str) -> bool:
        """Increment the per-user counter and return True if still within limit."""
        (count,) = incr_with_ttl(
            self.client, [(self._key(user_id), self.window_seconds)]
        )
        return count <= self.max_requests


class ReauthRateLimiter:
    """Re-authentication throttle, per actor **and** per IP (S1B, N26).

    Guards every ``current_password`` check of an authenticated caller (the
    email change and the password change). Each attempt is **pre-charged**:
    both counters advance in one :func:`incr_with_ttl` call *before* the hash is
    verified, so N concurrent wrong passwords cannot all pass a check-then-count
    gate and all hash. Over either limit, the caller gets ``429`` and no hash is
    computed.

    The per-actor window has the shape of the per-email login limiter. The
    per-IP window is deliberately looser, so one user's wrong attempts behind a
    shared NAT cannot lock re-authentication for everyone else on that address,
    and it is below the login per-IP cap. A successful verification resets only
    the per-actor counter (:meth:`reset_actor`); the per-IP counter is never
    reset, so a success cannot reopen a shared address's budget.

    The thresholds are code constants in this release (no setting). The
    ``security:`` prefix is covered by every maintained compose example's
    ``~security:*`` ACL pattern.
    """

    ACTOR_MAX_REQUESTS: Final[int] = 5
    IP_MAX_REQUESTS: Final[int] = 20
    WINDOW_SECONDS: Final[int] = 900  # 15 minutes
    ACTOR_PREFIX: Final[str] = "security:reauth:actor:"
    IP_PREFIX: Final[str] = "security:reauth:ip:"
    MAX_ID_LEN: Final[int] = 45  # covers IPv4 + IPv6 + port

    def __init__(self, client: Redis) -> None:
        self.client = client

    def _actor_key(self, user_id: str) -> str:
        return f"{self.ACTOR_PREFIX}{user_id}"

    def _ip_key(self, ip: str) -> str:
        safe = "".join(c for c in ip if c.isprintable())
        return f"{self.IP_PREFIX}{safe[: self.MAX_ID_LEN]}"

    def charge(self, user_id: str, ip: str) -> bool:
        """Charge one attempt to both windows; True while both are within limit."""
        actor_count, ip_count = incr_with_ttl(
            self.client,
            [
                (self._actor_key(user_id), self.WINDOW_SECONDS),
                (self._ip_key(ip), self.WINDOW_SECONDS),
            ],
        )
        return actor_count <= self.ACTOR_MAX_REQUESTS and (
            ip_count <= self.IP_MAX_REQUESTS
        )

    def reset_actor(self, user_id: str) -> None:
        """Clear the per-actor counter after a verified password."""
        self.client.delete(self._actor_key(user_id))


_ROTATE_SCRIPT = """
local old = KEYS[1]
local new = KEYS[2]
local ttl = tonumber(ARGV[1])
if redis.call('exists', old) == 0 then
  return 0
end
redis.call('del', old)
redis.call('setex', new, ttl, '1')
return 1
"""


class RedisRefreshStore:
    """Allowlist-based refresh token store backed by Redis.

    Each active refresh JTI is registered as a Redis key with a TTL matching
    the token's remaining lifetime.  Rotation atomically removes the consumed
    JTI and registers the replacement — making reuse detectable immediately.

    This inverts the blacklist approach used by ``RedisSessionManager``:
    an absent key means the token is unknown/revoked (safe-fail when Redis
    is flushed), whereas a present key confirms the token is active.
    """

    PREFIX: Final[str] = "rt:"

    def __init__(self, client: Redis) -> None:
        self.client = client

    def _key(self, jti: str) -> str:
        return f"{self.PREFIX}{jti}"

    def register(self, jti: str, ttl_seconds: int) -> None:
        """Mark *jti* as an active refresh token with the given TTL."""
        self.client.setex(self._key(jti), ttl_seconds, "1")

    def is_valid(self, jti: str) -> bool:
        """Return True if *jti* is a known, active refresh token."""
        return bool(self.client.exists(self._key(jti)))

    def rotate(self, old_jti: str, new_jti: str, ttl_seconds: int) -> bool:
        """Atomically invalidate *old_jti* and register *new_jti*.

        Executes a Lua script so the check-and-swap is serializable — no
        concurrent request can interleave between the existence check and
        the key swap.

        Returns True if the rotation succeeded.  Returns False if *old_jti*
        was already absent, indicating a concurrent rotation won the race or
        a genuine reuse attack.
        """
        result = self.client.eval(
            _ROTATE_SCRIPT,
            2,
            self._key(old_jti),
            self._key(new_jti),
            str(ttl_seconds),
        )
        return bool(result)

    def revoke(self, jti: str) -> None:
        """Permanently revoke *jti* (e.g. on explicit logout)."""
        self.client.delete(self._key(jti))


class RedisSessionManager:
    """
    Manages token revocation via a Redis-backed blacklist.
    """

    def __init__(self, client: Redis) -> None:
        """
        Initialize the RedisSessionManager.

        Args:
            client (Redis, optional): Redis client. If None, use default from core.deps.
        """
        self.client = client

    PREFIX = "jwt:blacklist:"

    def blacklist_jti(self, jti: str, ttl: int) -> None:
        """
        Add a JWT token identifier (JTI) to the Redis blacklist.

        Args:
            jti (str): The unique JWT identifier.
            ttl (int): Time-to-live in seconds.
        """
        self.client.setex(f"{self.PREFIX}{jti}", ttl, "revoked")

    def is_blacklisted(self, jti: str) -> bool:
        """
        Check if a given JWT identifier has been revoked.

        Args:
            jti (str): The unique JWT identifier.

        Returns:
            bool: True if blacklisted, False otherwise.
        """
        return bool(self.client.exists(f"{self.PREFIX}{jti}"))
