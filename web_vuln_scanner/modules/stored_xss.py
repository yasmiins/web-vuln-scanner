from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from urllib.parse import urlparse

from ..crawl import Form, FormInput, extract_links
from ..findings import Finding, Severity
from .base import Module

if TYPE_CHECKING:
    from ..scanner import ScanContext

log = logging.getLogger(__name__)

# Form input types we should not treat as injection targets (same set as SQLi).
_SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file", "hidden"}


def _make_marker() -> str:
    return "wvs" + secrets.token_hex(6)


def _build_payload(marker: str) -> str:
    # A raw <script> tag is the cleanest signal: if this exact substring shows
    # up in a rendered HTML response, the app failed to encode `<` and `>`.
    # Apps that correctly escape will render it as `&lt;script&gt;...` and the
    # literal-substring check below will not match.
    return f"<script>alert('{marker}')</script>"


@dataclass
class _Submission:
    input_name: str
    marker: str
    payload: str
    post_response_body: str


class StoredXssModule(Module):
    """Detects stored XSS by submitting an HTML-injection payload through each
    text-like form input and then checking whether the literal payload survives
    unescaped in any rendered page."""

    name: ClassVar[str] = "stored_xss"
    description: ClassVar[str] = (
        "Detect stored XSS by submitting a script payload through each form input "
        "and looking for the literal unescaped payload on rendered pages."
    )

    def run(self, ctx: "ScanContext") -> list[Finding]:
        findings: list[Finding] = []
        test_all_forms = bool(ctx.options.get("test_all_forms", False))

        for form in ctx.crawl.forms:
            if not test_all_forms and any(i.type == "password" for i in form.inputs):
                log.info(
                    "stored_xss: skipping auth-style form %s %s (use --test-all-forms to include)",
                    form.method.upper(), form.action,
                )
                continue
            findings.extend(self._test_form(ctx, form))
        return findings

    # ------------------------------------------------------------------------

    def _test_form(self, ctx: "ScanContext", form: Form) -> list[Finding]:
        injectable: list[FormInput] = [
            i for i in form.inputs if i.type not in _SKIP_INPUT_TYPES
        ]
        if not injectable:
            return []

        baseline_data = {i.name: i.value for i in form.inputs}
        submissions: list[_Submission] = []

        for inp in injectable:
            marker = _make_marker()
            payload = _build_payload(marker)
            data = {**baseline_data, inp.name: payload}
            try:
                resp = ctx.session.request(
                    form.method.upper(), form.action, **self._req_kwargs(form.method, data)
                )
            except Exception as e:
                log.debug(
                    "stored_xss: submit failed for %s field=%s: %s",
                    form.action, inp.name, e,
                )
                continue
            submissions.append(
                _Submission(
                    input_name=inp.name,
                    marker=marker,
                    payload=payload,
                    post_response_body=resp.text,
                )
            )

        if not submissions:
            return []

        confirmed: dict[str, Finding] = {}

        # First, look for the payload in each form-submission response body —
        # many apps redirect-and-render right after submit.
        for sub in submissions:
            if sub.input_name in confirmed:
                continue
            if sub.payload in sub.post_response_body:
                confirmed[sub.input_name] = self._make_finding(
                    sub, found_at=form.action, location="form response body"
                )

        # Build the revisit set: every page from the original crawl, plus any
        # same-host links discovered in the form-response bodies. The latter
        # catches pages CREATED by the submission itself (e.g. /post/N+1 after
        # POSTing /new-post) — those URLs aren't in the original crawl, so a
        # plain revisit would miss them.
        host = urlparse(ctx.base_url).netloc
        revisit: list[str] = list(dict.fromkeys(ctx.crawl.visited))
        for sub in submissions:
            for link in extract_links(form.action, sub.post_response_body):
                if urlparse(link).netloc == host and link not in revisit:
                    revisit.append(link)

        for url in revisit:
            if len(confirmed) == len(submissions):
                break
            try:
                resp = ctx.session.get(url)
            except Exception as e:
                log.debug("stored_xss: failed to revisit %s: %s", url, e)
                continue
            body = resp.text
            for sub in submissions:
                if sub.input_name in confirmed:
                    continue
                if sub.payload in body:
                    confirmed[sub.input_name] = self._make_finding(
                        sub, found_at=url, location=f"GET {url}"
                    )

        return list(confirmed.values())

    # ------------------------------------------------------------------------

    @staticmethod
    def _req_kwargs(method: str, payload: dict) -> dict:
        return {"params": payload} if method.lower() == "get" else {"data": payload}

    def _make_finding(self, sub: _Submission, *, found_at: str, location: str) -> Finding:
        return Finding(
            module=self.name,
            severity=Severity.HIGH,
            title=f"Stored XSS in `{sub.input_name}`",
            url=found_at,
            parameter=sub.input_name,
            payload=sub.payload,
            evidence=(
                f"submitted payload was reflected verbatim (unescaped) at {location}; "
                f"marker={sub.marker}"
            ),
            remediation=(
                "HTML-escape user content on output (Jinja autoescape, Markupsafe, "
                "or equivalent). Never render user-supplied strings as raw HTML."
            ),
        )
