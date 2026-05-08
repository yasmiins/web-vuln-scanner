from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlparse, parse_qsl

from bs4 import BeautifulSoup

from .http import ScanSession

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class FormInput:
    name: str
    value: str = ""
    type: str = "text"


@dataclass(frozen=True)
class Form:
    action: str
    method: str
    inputs: tuple[FormInput, ...]

    @property
    def input_names(self) -> tuple[str, ...]:
        return tuple(i.name for i in self.inputs)


@dataclass(frozen=True)
class ParamUrl:
    url: str
    params: tuple[tuple[str, str], ...]

    @property
    def param_names(self) -> tuple[str, ...]:
        return tuple(k for k, _ in self.params)

    def as_dict(self) -> dict[str, str]:
        return dict(self.params)


@dataclass
class CrawlResult:
    visited: list[str] = field(default_factory=list)
    param_urls: list[ParamUrl] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)


_SKIP_SCHEMES = {"mailto", "javascript", "tel", "data"}

# Path segments that almost always trigger a destructive or session-breaking
# action when GET'd. Following them as part of a crawl is harmful: /logout
# kills any authenticated session we're scanning under, and account-deletion
# style links can wreck the test target. Matched against exact path segments
# (case-insensitive), so e.g. /faqs/logout-help is still allowed.
_DESTRUCTIVE_PATH_SEGMENTS = {"logout", "signout", "sign-out", "log-out"}


def _is_destructive_link(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(seg in _DESTRUCTIVE_PATH_SEGMENTS for seg in path.split("/") if seg)


def _same_host(url: str, host: str) -> bool:
    return urlparse(url).netloc == host


def _normalize(url: str) -> str:
    """Drop fragment, normalize trailing slash for dedup."""
    url, _ = urldefrag(url)
    return url


def _extract_forms(base_url: str, html: str) -> list[Form]:
    soup = BeautifulSoup(html, "html.parser")
    forms: list[Form] = []
    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action") or base_url)
        method = (form.get("method") or "get").lower()
        inputs: list[FormInput] = []
        for tag in form.find_all(["input", "textarea", "select"]):
            name = tag.get("name")
            if not name:
                continue
            inputs.append(
                FormInput(
                    name=name,
                    value=tag.get("value") or "",
                    type=(tag.get("type") or tag.name or "text").lower(),
                )
            )
        if inputs:
            forms.append(Form(action=action, method=method, inputs=tuple(inputs)))
    return forms


def extract_links(base_url: str, html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href:
            continue
        scheme = urlparse(href).scheme
        if scheme and scheme not in {"http", "https"}:
            if scheme in _SKIP_SCHEMES:
                continue
        full = _normalize(urljoin(base_url, href))
        if _is_destructive_link(full):
            continue
        out.append(full)
    return out


def discover(session: ScanSession, max_pages: int = 20, max_depth: int = 2) -> CrawlResult:
    """BFS the target, collect URLs with query params and HTML forms."""
    result = CrawlResult()
    host = session.host
    start = session.base_url

    queue: deque[tuple[str, int]] = deque([(start, 0)])
    seen_pages: set[str] = set()
    seen_param_keys: set[tuple[str, tuple[str, ...]]] = set()
    seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()

    while queue and len(result.visited) < max_pages:
        url, depth = queue.popleft()
        if url in seen_pages or not _same_host(url, host):
            continue
        seen_pages.add(url)

        try:
            resp = session.get(url)
        except Exception as e:
            log.debug("crawl: failed to GET %s: %s", url, e)
            continue

        result.visited.append(url)
        ctype = resp.headers.get("Content-Type", "")
        if "html" not in ctype.lower():
            continue

        # Capture this URL itself if it has query params.
        parsed = urlparse(url)
        if parsed.query:
            params = tuple(parse_qsl(parsed.query, keep_blank_values=True))
            key = (parsed._replace(query="").geturl(), tuple(sorted(p[0] for p in params)))
            if params and key not in seen_param_keys:
                seen_param_keys.add(key)
                result.param_urls.append(ParamUrl(url=url, params=params))

        for form in _extract_forms(url, resp.text):
            form_key = (form.action, form.method, form.input_names)
            if form_key not in seen_forms:
                seen_forms.add(form_key)
                result.forms.append(form)

        if depth >= max_depth:
            continue

        for link in extract_links(url, resp.text):
            if not _same_host(link, host):
                continue
            # Add param-bearing links explicitly even if we won't visit them.
            link_parsed = urlparse(link)
            if link_parsed.query:
                params = tuple(parse_qsl(link_parsed.query, keep_blank_values=True))
                key = (link_parsed._replace(query="").geturl(), tuple(sorted(p[0] for p in params)))
                if params and key not in seen_param_keys:
                    seen_param_keys.add(key)
                    result.param_urls.append(ParamUrl(url=link, params=params))
            if link not in seen_pages:
                queue.append((link, depth + 1))

    return result
