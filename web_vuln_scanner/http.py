from __future__ import annotations

from urllib.parse import urljoin, urlparse

import requests

USER_AGENT = "web-vuln-scanner/0.1"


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
