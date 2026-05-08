from __future__ import annotations

from urllib.parse import parse_qs

import responses

from web_vuln_scanner.http import ScanSession

LOGIN_PAGE_WITH_CSRF = """
<html><body>
  <form action="/login" method="post">
    <input type="hidden" name="csrf_token" value="TOK123">
    <input type="text" name="username">
    <input type="password" name="password">
  </form>
</body></html>
"""

LOGGED_IN_PAGE = "<html><body>Welcome, alice. <a href='/logout'>Logout</a></body></html>"


def test_login_includes_csrf_token(mocked_responses):
    captured = {}

    def post_handler(request):
        captured["body"] = parse_qs(request.body or "")
        return (302, {"Location": "/"}, "")

    mocked_responses.add(
        responses.GET, "http://example.test/login", body=LOGIN_PAGE_WITH_CSRF, status=200
    )
    mocked_responses.add_callback(responses.POST, "http://example.test/login", callback=post_handler)
    # POST redirects to /; requests follows it — mock the target.
    mocked_responses.add(responses.GET, "http://example.test/", body=LOGGED_IN_PAGE, status=200)
    # Verification GET — server redirects authenticated users away.
    mocked_responses.add(
        responses.GET, "http://example.test/login",
        status=302, headers={"Location": "/"}, body="",
    )

    session = ScanSession("http://example.test", timeout=2.0)
    assert session.login("/login", "alice", "hunter2") is True
    assert captured["body"]["csrf_token"] == ["TOK123"]
    assert captured["body"]["username"] == ["alice"]
    assert captured["body"]["password"] == ["hunter2"]


def test_login_failure_when_password_input_still_present(mocked_responses):
    mocked_responses.add(
        responses.GET, "http://example.test/login", body=LOGIN_PAGE_WITH_CSRF, status=200
    )
    mocked_responses.add(
        responses.POST, "http://example.test/login", body=LOGIN_PAGE_WITH_CSRF, status=200
    )
    # Bad creds — verification GET still shows the login form.
    mocked_responses.add(
        responses.GET, "http://example.test/login", body=LOGIN_PAGE_WITH_CSRF, status=200
    )

    session = ScanSession("http://example.test", timeout=2.0)
    assert session.login("/login", "alice", "wrong") is False


def test_login_success_when_verify_page_has_no_password_input(mocked_responses):
    mocked_responses.add(
        responses.GET, "http://example.test/login", body=LOGIN_PAGE_WITH_CSRF, status=200
    )
    mocked_responses.add(
        responses.POST, "http://example.test/login", body=LOGGED_IN_PAGE, status=200
    )
    # Verification GET: still 200 (no redirect) but page no longer has a password input.
    mocked_responses.add(
        responses.GET, "http://example.test/login", body=LOGGED_IN_PAGE, status=200
    )

    session = ScanSession("http://example.test", timeout=2.0)
    assert session.login("/login", "alice", "hunter2") is True


def test_login_returns_false_when_no_form(mocked_responses):
    mocked_responses.add(
        responses.GET, "http://example.test/login",
        body="<html><body>404</body></html>", status=404,
    )
    session = ScanSession("http://example.test", timeout=2.0)
    assert session.login("/login", "alice", "hunter2") is False
