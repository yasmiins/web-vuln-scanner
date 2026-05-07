from __future__ import annotations

import pytest
import responses as _responses

from web_vuln_scanner.crawl import CrawlResult
from web_vuln_scanner.http import ScanSession
from web_vuln_scanner.scanner import ScanContext


@pytest.fixture
def mocked_responses():
    with _responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        yield rsps


@pytest.fixture
def make_ctx():
    """Build a ScanContext for a given base URL with a pre-populated CrawlResult."""

    def _factory(base_url: str = "http://example.test", *, param_urls=None, forms=None) -> ScanContext:
        session = ScanSession(base_url, timeout=2.0)
        crawl = CrawlResult(
            visited=[base_url],
            param_urls=list(param_urls or []),
            forms=list(forms or []),
        )
        return ScanContext(session=session, base_url=session.base_url, crawl=crawl)

    return _factory
