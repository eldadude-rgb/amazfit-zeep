"""Zepp password login, plus a token cache.

Differences from the recon spike, all of them forced by what the spike found:

* One login attempt, never a loop. A refusal reports how many of 10 attempts
  are used, and that counter is shared across every host and region -- so a
  retry loop walks the account toward a lockout.
* The region host comes from Zepp's domain route, which knows the account's
  real region; we never guess.
* The token is cached, so a server restart does not mean a fresh login. Only
  the credential is cached. No health data is ever written to disk.

Sign-in follows Zepp's own website (user.huami.com), not its phone app. The
previous login named the phone app in step 1's headers and in step 2's
`source`, and the phone app ended our session each time it started afresh.
Checked on one account on 2026-12-30: the previous login's token was refused
after one restart of the phone app; a website token still worked after three.
(The reverse, our login evicting the phone, is GitHub issue #5.) So nothing
here may identify as `com.huami.midong` or `com.huami.watch.hmwatchmanager`.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

_REDIRECT = "https://s3-us-west-2.amazonaws.com/hm-registration/successsignin.html"

_STEP1_URL = "https://api-user.huami.com/registrations/{account}/tokens"
_STEP2_URL = "https://account.huami.com/v1/accounts/connect/huami/callback"
_DOMAIN_URL = "https://account.huami.com/d"
_DEFAULT_DATA_HOST = "api-mifit.zepp.com"

# How we identify when signing in. Must NOT be the phone app -- see the
# module docstring.
_CLIENT_APP_NAME = "com.huami.webapp"

_STEP1_HEADERS = {
    "app_name": _CLIENT_APP_NAME,
    "origin": "https://user.huami.com", "referer": "https://user.huami.com/",
}

# Sent with every data request, as the website does.
DATA_HEADERS = {"appPlatform": "web", "appname": "com.xiaomi.hm.health"}

# The app_token's lifetime when Zepp does not state a believable one.
_DEFAULT_TTL = 30 * 86400
_MIN_TTL = 2 * 86400


class LoginError(RuntimeError):
    """Login failed. Message is safe to surface; it never contains secrets.

    `rejected` is True only when Zepp itself refused the credentials, which
    is what counts toward its lockout.
    """

    def __init__(self, message: str, rejected: bool = False,
                 attempts: str | None = None, maximum: str | None = None) -> None:
        super().__init__(message)
        self.rejected = rejected
        self.attempts = attempts
        self.maximum = maximum


@dataclass
class Credential:
    app_token: str
    user_id: str
    region_host: str
    country_code: str
    expires_at: float
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def expired(self) -> bool:
        # Refresh an hour early rather than discover expiry mid-request.
        return time.time() >= self.expires_at - 3600

    def to_json(self) -> dict[str, Any]:
        return {
            "app_token": self.app_token, "user_id": self.user_id,
            "region_host": self.region_host, "country_code": self.country_code,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_json(cls, blob: dict[str, Any]) -> "Credential":
        return cls(
            app_token=blob["app_token"], user_id=blob["user_id"],
            region_host=blob["region_host"],
            country_code=blob.get("country_code", ""),
            expires_at=float(blob["expires_at"]),
        )


def _region_host(client: httpx.Client, app_token: str) -> str:
    """The regional alias of the data host for this account.

    The route answers with a list mapping each logical host to its aliases,
    e.g. api-mifit.zepp.com -> api-mifit-us3.zepp.com.
    """
    try:
        entries = client.get(
            _DOMAIN_URL, params={"dn": _DEFAULT_DATA_HOST},
            headers={"apptoken": app_token}, timeout=20).json()
    except (httpx.HTTPError, ValueError):
        return _DEFAULT_DATA_HOST
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or entry.get("host") != _DEFAULT_DATA_HOST:
            continue
        cnames = entry.get("cnames") or []
        # The token goes to this host, so accept nothing outside Zepp.
        if (cnames and isinstance(cnames[0], str)
                and re.fullmatch(r"[a-z0-9-]+\.zepp\.com", cnames[0])):
            return cnames[0]
    return _DEFAULT_DATA_HOST


def login(client: httpx.Client, email: str, password: str,
          country: str = "US") -> Credential:
    """Two-step password login. Exactly one attempt at each step."""
    response = client.post(
        _STEP1_URL.format(account=urllib.parse.quote(email, safe="")),
        headers=_STEP1_HEADERS, follow_redirects=False, timeout=20, data={
            "country_code": country, "password": password, "name": "",
            "client_id": "HuaMi", "redirect_uri": _REDIRECT,
            "state": "REDIRECTION", "token": "access", "json_response": "true",
        },
    )
    try:
        body = response.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    access_code = body.get("access")

    if not access_code:
        error = body.get("error") or "no access code returned"
        attempts = str(body["attempts"]) if body.get("attempts") else None
        maximum = str(body.get("max_attempts") or 10)
        detail = f" (failed attempt {attempts} of {maximum})" if attempts else ""
        raise LoginError(
            f"Zepp login rejected the credentials: {error}{detail}. "
            "Check ZEPP_EMAIL and ZEPP_PASSWORD. This is not retried "
            "automatically -- repeated failures lock the account.",
            # No error code means Zepp failed, not that it judged the password.
            rejected="error" in body or response.status_code in (400, 401, 403),
            attempts=attempts, maximum=maximum if attempts else None,
        )

    # Step 2: exchange the one-time code. The token comes back in cookies on
    # a redirect to the website, which is not followed.
    response = client.get(
        _STEP2_URL, follow_redirects=False, timeout=20, params={
            "appname": _CLIENT_APP_NAME,
            "state": "allow_registration=false&REDIRECTION",
            "region": body.get("region", ""), "access": access_code,
            "expiration": body.get("expiration", ""),
        },
    )
    cookies = {cookie.name: cookie for cookie in response.cookies.jar}
    client.cookies.clear()
    if not {"apptoken", "userid"} <= cookies.keys():
        raise LoginError(
            f"Token exchange returned HTTP {response.status_code} but no "
            "app_token.")
    app_token = str(cookies["apptoken"].value)

    # A cookie may be told to go sooner than the token it holds, so a short
    # life is not believed. If the token ends early, Zepp answers 401.
    now = time.time()
    expires_at = float(cookies["apptoken"].expires or 0)
    if expires_at < now + _MIN_TTL:
        expires_at = now + _DEFAULT_TTL

    return Credential(
        app_token=app_token,
        user_id=str(cookies["userid"].value),
        region_host=_region_host(client, app_token),
        country_code=country,
        expires_at=expires_at,
    )


# --------------------------------------------------------------------------
# Token cache
# --------------------------------------------------------------------------

def cache_path() -> Path:
    override = os.environ.get("ZEPP_TOKEN_CACHE")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".zepp-mcp" / "token.json"


def cache_enabled() -> bool:
    return os.environ.get("ZEPP_TOKEN_CACHE", "").lower() not in ("0", "off", "none")


def load_cached() -> Credential | None:
    if not cache_enabled():
        return None
    path = cache_path()
    if not path.is_file():
        return None
    try:
        credential = Credential.from_json(json.loads(path.read_text()))
    except (ValueError, KeyError, OSError):
        return None
    return None if credential.expired else credential


def save_cached(credential: Credential) -> None:
    if not cache_enabled():
        return
    path = cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(credential.to_json(), indent=2))
        path.chmod(0o600)
    except OSError:
        pass  # A cache miss is recoverable; a crashed server is not.


def clear_cached() -> None:
    try:
        cache_path().unlink(missing_ok=True)
    except OSError:
        pass


def describe_expiry(credential: Credential) -> str:
    when = dt.datetime.fromtimestamp(credential.expires_at, dt.UTC)
    return when.isoformat(timespec="seconds")
