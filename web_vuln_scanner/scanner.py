from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .crawl import CrawlResult, discover
from .findings import Finding
from .http import ScanSession
from .modules.base import Module

log = logging.getLogger(__name__)


@dataclass
class ScanContext:
    session: ScanSession
    base_url: str
    crawl: CrawlResult
    options: dict = field(default_factory=dict)


@dataclass
class LoginConfig:
    url: str
    username: str
    password: str
    username_field: str = "username"
    password_field: str = "password"


class LoginFailed(RuntimeError):
    pass


class Scanner:
    def __init__(self, modules: list[Module], timeout: float = 10.0, max_pages: int = 20):
        self.modules = modules
        self.timeout = timeout
        self.max_pages = max_pages

    def run(
        self,
        target_url: str,
        only_modules: set[str] | None = None,
        options: dict | None = None,
        login: LoginConfig | None = None,
    ) -> list[Finding]:
        session = ScanSession(target_url, timeout=self.timeout)
        if login is not None:
            log.info("logging in at %s as %r", login.url, login.username)
            ok = session.login(
                login.url, login.username, login.password,
                username_field=login.username_field,
                password_field=login.password_field,
            )
            if not ok:
                raise LoginFailed(
                    f"login at {login.url} failed — check credentials, login URL, "
                    "and field names (--login-username-field / --login-password-field)"
                )
            log.info("login OK; crawling as %r", login.username)
        log.info("crawling %s", target_url)
        crawl = discover(session, max_pages=self.max_pages)
        log.info(
            "crawl finished: visited=%d param_urls=%d forms=%d",
            len(crawl.visited), len(crawl.param_urls), len(crawl.forms),
        )

        ctx = ScanContext(
            session=session,
            base_url=session.base_url,
            crawl=crawl,
            options=dict(options or {}),
        )

        findings: list[Finding] = []
        for module in self.modules:
            if only_modules is not None and module.name not in only_modules:
                continue
            log.info("running module: %s", module.name)
            try:
                module_findings = module.run(ctx)
            except Exception as e:
                log.exception("module %s raised: %s", module.name, e)
                continue
            log.info("module %s produced %d finding(s)", module.name, len(module_findings))
            findings.extend(module_findings)

        return findings
