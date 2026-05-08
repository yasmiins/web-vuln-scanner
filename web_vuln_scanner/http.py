from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

USER_AGENT = "web-vuln-scanner/0.1"

log = logging.getLogger(__name__)


class ScanSession:
    """Thin wrapper around requests.Session with shared timeout, UA, and base URL."""

    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    @property
    def host(self) -> str:
        return urlparse(self.base_url).netloc

    def _resolve(self, url_or_path: str) -> str:
        return urljoin(self.base_url, url_or_path)

    def get(self, url_or_path: str, params: dict | None = None, allow_redirects: bool = True) -> requests.Response:
        return self.session.get(
            self._resolve(url_or_path),
            params=params,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )

    def post(self, url_or_path: str, data: dict | None = None, allow_redirects: bool = True) -> requests.Response:
        return self.session.post(
            self._resolve(url_or_path),
            data=data,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )

    def request(self, method: str, url_or_path: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method, self._resolve(url_or_path), **kwargs)

    def login(
        self,
        login_url: str,
        username: str,
        password: str,
        *,
        username_field: str = "username",
        password_field: str = "password",
    ) -> bool:
        """Submit credentials to a login form, persisting the session cookie.

        Hidden inputs on the login page (CSRF tokens, etc.) are scraped and
        re-submitted so frameworks like Flask-WTF accept the POST. Returns True
        if a follow-up GET of the login URL no longer renders a password input
        (or redirects away), which is a reliable proxy for "we have a session".
        """
        try:
            page = self.get(login_url, allow_redirects=True)
        except Exception as e:
            log.warning("login: GET %s failed: %s", login_url, e)
            return False

        soup = BeautifulSoup(page.text, "html.parser")
        form = soup.find("form")
        if form is None:
            log.warning("login: no <form> found at %s", login_url)
            return False

        hidden = {
            inp["name"]: inp.get("value", "")
            for inp in form.find_all("input")
            if inp.get("type") == "hidden" and inp.get("name")
        }
        action = urljoin(self._resolve(login_url), form.get("action") or login_url)
        data = {**hidden, username_field: username, password_field: password}

        try:
            post = self.session.post(action, data=data, timeout=self.timeout, allow_redirects=False)
        except Exception as e:
            log.warning("login: POST %s failed: %s", action, e)
            return False

        # A redirect immediately after login POST is the strongest signal of
        # success — failed logins almost always re-render the form with 200.
        if post.is_redirect:
            return True

        # Fallback for apps that 200 on success: re-fetch the login URL and
        # check that the password input is no longer rendered.
        try:
            verify = self.get(login_url, allow_redirects=False)
        except Exception as e:
            log.warning("login: verification GET %s failed: %s", login_url, e)
            return False
        if verify.is_redirect:
            return True
        verify_soup = BeautifulSoup(verify.text, "html.parser")
        return verify_soup.find("input", {"type": "password"}) is None
