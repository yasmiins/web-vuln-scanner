from __future__ import annotations

import hashlib

import responses
from itsdangerous import URLSafeTimedSerializer

from web_vuln_scanner.crawl import Form, FormInput
from web_vuln_scanner.findings import Severity
from web_vuln_scanner.modules.auth_flaws import AuthFlawsModule


def _sign_flask_cookie(payload: dict, secret: str) -> str:
    return URLSafeTimedSerializer(
        secret,
        salt="cookie-session",
        signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha1},
    ).dumps(payload)


# ---- CSRF checks ----------------------------------------------------------


def test_csrf_missing_flagged(mocked_responses, make_ctx):
    form = Form(
        action="http://example.test/comment",
        method="post",
        inputs=(
            FormInput(name="body", value="", type="text"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    findings = AuthFlawsModule().run(ctx)
    csrf = [f for f in findings if "CSRF" in f.title]
    assert len(csrf) == 1
    assert csrf[0].severity == Severity.HIGH
    assert csrf[0].url == "http://example.test/comment"


def test_csrf_present_not_flagged(mocked_responses, make_ctx):
    form = Form(
        action="http://example.test/comment",
        method="post",
        inputs=(
            FormInput(name="csrf_token", value="abc", type="hidden"),
            FormInput(name="body", value="", type="text"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    findings = AuthFlawsModule().run(ctx)
    assert not any("CSRF" in f.title for f in findings)


def test_csrf_get_form_not_flagged(mocked_responses, make_ctx):
    """GET forms don't change server state; CSRF isn't required."""
    form = Form(
        action="http://example.test/search",
        method="get",
        inputs=(FormInput(name="q", value="", type="text"),),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    findings = AuthFlawsModule().run(ctx)
    assert not any("CSRF" in f.title for f in findings)


# ---- Debug console --------------------------------------------------------


def test_debug_console_flagged(mocked_responses, make_ctx):
    debug_body = (
        "<html><head><title>Werkzeug Debugger</title></head>"
        "<body>Interactive Console</body></html>"
    )
    mocked_responses.add(
        responses.GET, "http://example.test/console", body=debug_body, status=200
    )
    ctx = make_ctx("http://example.test")
    findings = AuthFlawsModule().run(ctx)
    debug = [f for f in findings if "debug console" in f.title.lower()]
    assert len(debug) == 1
    assert debug[0].severity == Severity.CRITICAL


def test_debug_console_404_not_flagged(mocked_responses, make_ctx):
    mocked_responses.add(
        responses.GET, "http://example.test/console", status=404
    )
    ctx = make_ctx("http://example.test")
    findings = AuthFlawsModule().run(ctx)
    assert not any("debug console" in f.title.lower() for f in findings)


def test_debug_console_200_but_not_werkzeug(mocked_responses, make_ctx):
    """/console is a real page but not the Werkzeug debugger — no finding."""
    mocked_responses.add(
        responses.GET, "http://example.test/console",
        body="<html><body>Admin console — please log in.</body></html>",
        status=200,
    )
    ctx = make_ctx("http://example.test")
    findings = AuthFlawsModule().run(ctx)
    assert not any("debug console" in f.title.lower() for f in findings)


# ---- Weak session secret --------------------------------------------------


def test_weak_session_secret_flagged(mocked_responses, make_ctx):
    ctx = make_ctx("http://example.test")
    cookie = _sign_flask_cookie({"user_id": 42}, "secret")
    ctx.session.session.cookies.set("session", cookie, domain="example.test")
    findings = AuthFlawsModule().run(ctx)
    weak = [f for f in findings if "session secret" in f.title.lower()]
    assert len(weak) == 1
    assert weak[0].severity == Severity.CRITICAL
    assert weak[0].payload == "secret"


def test_strong_session_secret_not_flagged(mocked_responses, make_ctx):
    ctx = make_ctx("http://example.test")
    cookie = _sign_flask_cookie(
        {"user_id": 42},
        "a1b2c3d4e5f6-not-in-any-dictionary-8901234567890abcdef",
    )
    ctx.session.session.cookies.set("session", cookie, domain="example.test")
    findings = AuthFlawsModule().run(ctx)
    assert not any("session secret" in f.title.lower() for f in findings)


def test_no_session_cookie_not_flagged(mocked_responses, make_ctx):
    ctx = make_ctx("http://example.test")
    findings = AuthFlawsModule().run(ctx)
    assert not any("session secret" in f.title.lower() for f in findings)


# ---- Rate limiting --------------------------------------------------------


def test_rate_limiting_missing_flagged(mocked_responses, make_ctx):
    """All 10 login attempts get the same 200 response — no throttling."""
    login_form = Form(
        action="http://example.test/login",
        method="post",
        inputs=(
            FormInput(name="username", value="", type="text"),
            FormInput(name="password", value="", type="password"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[login_form])
    mocked_responses.add(
        responses.POST, "http://example.test/login",
        body="<html><body>Invalid credentials</body></html>",
        status=200,
    )
    findings = AuthFlawsModule().run(ctx)
    rl = [f for f in findings if "rate limiting" in f.title.lower()]
    assert len(rl) == 1
    assert rl[0].severity == Severity.MEDIUM


def test_rate_limiting_429_response_stops_check(mocked_responses, make_ctx):
    """Server starts throttling with 429 — check bails out, no finding."""
    login_form = Form(
        action="http://example.test/login",
        method="post",
        inputs=(
            FormInput(name="username", value="", type="text"),
            FormInput(name="password", value="", type="password"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[login_form])
    # First 2 fail with 200, then 429 kicks in.
    for _ in range(2):
        mocked_responses.add(
            responses.POST, "http://example.test/login",
            body="<html><body>Invalid credentials</body></html>",
            status=200,
        )
    mocked_responses.add(
        responses.POST, "http://example.test/login",
        body="Too many attempts", status=429,
    )
    findings = AuthFlawsModule().run(ctx)
    assert not any("rate limiting" in f.title.lower() for f in findings)


def test_rate_limiting_no_login_form_skipped(mocked_responses, make_ctx):
    ctx = make_ctx("http://example.test")
    findings = AuthFlawsModule().run(ctx)
    assert not any("rate limiting" in f.title.lower() for f in findings)
