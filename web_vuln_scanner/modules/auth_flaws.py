from __future__ import annotations

import hashlib
import logging
import secrets as py_secrets
from typing import TYPE_CHECKING, ClassVar
from urllib.parse import urljoin

from itsdangerous import BadSignature, URLSafeTimedSerializer

from ..crawl import extract_forms
from ..findings import Finding, Severity
from .base import Module

if TYPE_CHECKING:
    from ..crawl import Form
    from ..scanner import ScanContext

log = logging.getLogger(__name__)

# Common CSRF hidden-input names across frameworks (Flask-WTF, Django, Rails,
# Laravel, generic). Case-insensitive match.
_CSRF_INPUT_NAMES = {
    "csrf_token", "csrfmiddlewaretoken", "_token", "authenticity_token",
    "_csrf", "csrf", "__csrf", "csrftoken",
}

# Small dictionary of default / example secrets. Meant to catch "forgot to
# change the placeholder", not to be a serious wordlist — a real attacker
# would use rockyou or similar. Keep short to keep runtime bounded.
_COMMON_SECRETS = [
    "secret", "dev", "development", "changeme", "changeit", "password",
    "test", "flask", "flaskapp", "your-secret-key", "your_secret_key",
    "supersecret", "insecure", "django-insecure", "s3cret", "keyboardcat",
    "hunter2", "keep-it-secret", "SECRET_KEY", "0", "1", "12345",
    "keepitsecret",
]

# Login rate-limit probe. 10 is enough to defeat forgiving policies while
# staying under most real ones (e.g. 5/min → 11th attempt would 429).
_RATE_LIMIT_ATTEMPTS = 10
_RATE_LIMIT_INDICATORS = (
    "rate limit", "too many", "captcha", "throttl", "slow down", "try again later",
)

# When picking a form to probe for rate limiting, prefer forms whose action
# path contains one of these — otherwise we might spam registration.
_LOGIN_PATH_HINTS = ("login", "signin", "sign-in", "log-in", "auth")


class AuthFlawsModule(Module):
    """Detect authentication-mechanism weaknesses.

    Four checks: missing CSRF tokens on POST forms, Werkzeug debug console
    reachable, Flask session cookie signed with a known-weak secret, and no
    rate limiting on the login form. Plaintext password storage isn't
    detectable directly from HTTP traffic; it's typically confirmed via SQLi
    post-exploitation.
    """

    name: ClassVar[str] = "auth_flaws"
    description: ClassVar[str] = (
        "Detect authentication mechanism weaknesses: missing CSRF tokens, "
        "enabled debug mode, weak session secret, and missing login rate limiting."
    )

    def run(self, ctx: "ScanContext") -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._check_csrf(ctx))
        findings.extend(self._check_debug_console(ctx))
        findings.extend(self._check_weak_session_secret(ctx))
        findings.extend(self._check_login_rate_limit(ctx))
        return findings

    # ---- 1. CSRF tokens on POST forms --------------------------------------

    def _check_csrf(self, ctx: "ScanContext") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for form in ctx.crawl.forms:
            if form.method.lower() != "post":
                continue
            if form.action in seen:
                continue
            seen.add(form.action)
            has_token = any(
                inp.name.lower() in _CSRF_INPUT_NAMES for inp in form.inputs
            )
            if has_token:
                continue
            findings.append(Finding(
                module=self.name,
                severity=Severity.HIGH,
                title=f"Missing CSRF token in POST form to {form.action}",
                url=form.action,
                evidence=(
                    "form has no hidden input matching common CSRF token names "
                    f"({sorted(_CSRF_INPUT_NAMES)})"
                ),
                remediation=(
                    "Add a CSRF token to state-changing forms and validate it "
                    "server-side. Flask: use Flask-WTF's CSRFProtect. Django: "
                    "the middleware is on by default — ensure it's enabled."
                ),
            ))
        return findings

    # ---- 2. Werkzeug debug console -----------------------------------------

    def _check_debug_console(self, ctx: "ScanContext") -> list[Finding]:
        console_url = urljoin(ctx.base_url, "/console")
        try:
            resp = ctx.session.get(console_url)
        except Exception as e:
            log.debug("auth_flaws: /console GET failed: %s", e)
            return []
        if resp.status_code != 200:
            return []
        body_lc = resp.text.lower()
        if "werkzeug" in body_lc and ("console" in body_lc or "debugger" in body_lc):
            return [Finding(
                module=self.name,
                severity=Severity.CRITICAL,
                title="Werkzeug debug console accessible at /console",
                url=console_url,
                evidence=(
                    "/console returned 200 with Werkzeug debugger UI — the "
                    "interactive console permits arbitrary Python code execution"
                ),
                remediation=(
                    "Never run Flask with debug=True in a reachable environment. "
                    "Set debug=False (or FLASK_ENV=production) before deploying."
                ),
            )]
        return []

    # ---- 3. Weak Flask session secret --------------------------------------

    def _check_weak_session_secret(self, ctx: "ScanContext") -> list[Finding]:
        session_cookie = ctx.session.session.cookies.get("session")
        if not session_cookie:
            log.debug("auth_flaws: no session cookie present; skipping secret check")
            return []
        # Flask cookies have the shape <b64_json>.<b64_ts>.<b64_hmac>.
        if session_cookie.count(".") != 2:
            return []

        signer_kwargs = {"key_derivation": "hmac", "digest_method": hashlib.sha1}
        for candidate in _COMMON_SECRETS:
            serializer = URLSafeTimedSerializer(
                candidate, salt="cookie-session", signer_kwargs=signer_kwargs,
            )
            try:
                serializer.loads(session_cookie)
            except BadSignature:
                continue
            except Exception as e:
                log.debug("auth_flaws: secret candidate %r raised: %s", candidate, e)
                continue
            return [Finding(
                module=self.name,
                severity=Severity.CRITICAL,
                title="Weak Flask session secret",
                url=ctx.base_url,
                payload=candidate,
                evidence=(
                    f"session cookie verifies against candidate secret {candidate!r} "
                    "— an attacker who knows the secret can forge any user's session"
                ),
                remediation=(
                    "Generate a strong random secret (e.g. secrets.token_hex(32)) "
                    "and load it from an environment variable. Never commit the "
                    "secret to source or leave a placeholder like 'dev' in production."
                ),
            )]
        return []

    # ---- 4. Missing rate limiting on login ---------------------------------

    def _check_login_rate_limit(self, ctx: "ScanContext") -> list[Finding]:
        login_form = self._find_login_form(ctx)
        if login_form is None:
            log.debug("auth_flaws: no login-like form found; skipping rate-limit check")
            return []
        pw_field = next(
            (i.name for i in login_form.inputs if i.type == "password"), None
        )
        user_field = next(
            (i.name for i in login_form.inputs if i.type in {"text", "email"}), None
        )
        if pw_field is None or user_field is None:
            return []

        baseline_data = {i.name: i.value for i in login_form.inputs}
        fake_user = "wvs_rl_" + py_secrets.token_hex(4)
        statuses: list[int] = []

        for attempt in range(_RATE_LIMIT_ATTEMPTS):
            data = {**baseline_data, user_field: fake_user, pw_field: "wrong-pass"}
            try:
                resp = ctx.session.request(
                    login_form.method.upper(),
                    login_form.action,
                    data=data,
                )
            except Exception as e:
                log.debug("auth_flaws: rate-limit probe %d failed: %s", attempt, e)
                return []
            statuses.append(resp.status_code)
            if resp.status_code == 429:
                return []
            body_lc = resp.text.lower()
            if any(indicator in body_lc for indicator in _RATE_LIMIT_INDICATORS):
                return []

        return [Finding(
            module=self.name,
            severity=Severity.MEDIUM,
            title=f"No rate limiting on {login_form.action}",
            url=login_form.action,
            evidence=(
                f"{_RATE_LIMIT_ATTEMPTS} consecutive failed login attempts returned "
                f"statuses {statuses} with no throttling indicators — brute force is unrestricted"
            ),
            remediation=(
                "Rate-limit login attempts per IP and per account (e.g. 5 attempts "
                "per 5 minutes). Add exponential backoff or CAPTCHA after the limit."
            ),
        )]

    @staticmethod
    def _find_login_form(ctx: "ScanContext") -> "Form | None":
        """Pick the form most likely to be login: password input AND action
        path contains a login-like segment. Falls back to any password-bearing
        form in the crawl, and finally to fetching --login-url directly (which
        may not be crawlable once we're already authenticated: many sites hide
        login/register links behind an anonymous nav)."""
        password_forms = [
            f for f in ctx.crawl.forms
            if any(i.type == "password" for i in f.inputs)
        ]
        for form in password_forms:
            if any(hint in form.action.lower() for hint in _LOGIN_PATH_HINTS):
                return form
        if password_forms:
            return password_forms[0]

        login_url = ctx.options.get("login_url")
        if not login_url:
            return None
        try:
            resp = ctx.session.get(login_url)
        except Exception as e:
            log.debug("auth_flaws: fallback fetch of login form failed: %s", e)
            return None
        for form in extract_forms(login_url, resp.text):
            if any(i.type == "password" for i in form.inputs):
                return form
        return None
