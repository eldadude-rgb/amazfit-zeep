"""Tests for the sign-in, against a stand-in for Zepp's website.

The property that matters most: nothing sent may name the phone app. When it
did, the phone app and this client kept ending each other's sessions.
"""

from __future__ import annotations

import time
from urllib.parse import parse_qs

import httpx
import pytest

from zepp_mcp import auth

PHONE_APPS = ("midong", "hmwatchmanager")


class Site:
    def __init__(self):
        self.requests = []
        self.step1 = httpx.Response(200, json={
            "access": "one-time-code", "region": "us-west-2", "expiration": 5})
        self.cookies = ["apptoken=tok-1; Path=/; Domain=huami.com",
                        "userid=42; Path=/; Domain=huami.com"]
        self.domains = [{"host": "api-mifit.zepp.com",
                         "cnames": ["api-mifit-us2.zepp.com"]}]

    def __call__(self, request):
        self.requests.append(request)
        if request.url.path.startswith("/registrations/"):
            return self.step1
        if request.url.path.endswith("/callback"):
            return httpx.Response(302, headers=[
                ("location", "https://user.huami.com"),
                *(("set-cookie", c) for c in self.cookies)])
        assert request.url.path == "/d"
        return httpx.Response(200, json=self.domains)

    def login(self, email="e+x@example.com"):
        with httpx.Client(transport=httpx.MockTransport(self)) as client:
            credential = auth.login(client, email, "p&w")
            assert not client.cookies
            return credential


@pytest.fixture
def site():
    return Site()


def test_login_returns_the_account_and_its_region(site):
    credential = site.login()
    assert credential.app_token == "tok-1"
    assert credential.user_id == "42"
    assert credential.region_host == "api-mifit-us2.zepp.com"
    first, second, third = site.requests
    assert first.url.raw_path == b"/registrations/e%2Bx%40example.com/tokens"
    assert parse_qs(first.content.decode())["password"] == ["p&w"]
    assert second.url.params["access"] == "one-time-code"
    assert third.headers["apptoken"] == "tok-1"


def test_login_never_names_the_phone_app(site):
    site.login()
    for request in site.requests:
        sent = f"{request.url} {request.headers.raw} {request.content!r}"
        assert not any(name in sent for name in PHONE_APPS)
    assert not any(name in str(auth.DATA_HEADERS) for name in PHONE_APPS)


@pytest.mark.parametrize(("attributes", "days"), [
    ("", 30), ("; Max-Age=3600", 30), ("; Max-Age=864000", 10)])
def test_a_believable_cookie_lifetime_is_used(site, attributes, days):
    site.cookies[0] += attributes
    left = site.login().expires_at - time.time()
    assert left == pytest.approx(days * 86400, abs=60)


@pytest.mark.parametrize("domains", [
    [], {"error_code": "0100"},
    [{"host": "api-mifit.zepp.com", "cnames": ["evil.example.com"]}],
    [{"host": "api-mifit.zepp.com", "cnames": ["evil.example/.zepp.com"]}]])
def test_an_unusable_region_falls_back_to_the_global_host(site, domains):
    site.domains = domains
    assert site.login().region_host == "api-mifit.zepp.com"


def test_a_refused_password_is_tried_once_and_counted(site):
    site.step1 = httpx.Response(200, json={"error": "401", "attempts": 3})
    with pytest.raises(auth.LoginError, match="attempt 3 of 10") as caught:
        site.login()
    assert caught.value.rejected and caught.value.attempts == "3"
    assert len(site.requests) == 1
    assert "p&w" not in str(caught.value)


def test_an_outage_is_not_counted_as_a_bad_password(site):
    site.step1 = httpx.Response(502, text="<html>")
    with pytest.raises(auth.LoginError) as caught:
        site.login()
    assert not caught.value.rejected


def test_a_refused_exchange_does_not_leak_the_code(site):
    site.cookies = ["error=0100; Path=/; Domain=huami.com"]
    with pytest.raises(auth.LoginError, match="HTTP 302") as caught:
        site.login()
    assert "one-time-code" not in str(caught.value)
