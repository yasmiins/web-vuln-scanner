from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests

from ..findings import Finding, Severity
from ..http import USER_AGENT
from .base import Module

if TYPE_CHECKING:
    from ..scanner import ScanContext

log = logging.getLogger(__name__)

# Neighbor offsets probed on each side of an observed ID. Kept small to bound
# the request count — one hit is enough to confirm the vuln pattern.
_ID_OFFSETS = (-1, 1, -5, 5)

# Similarity thresholds — the shorter response must be at least this fraction
# of the longer for the two to count as "same shape."
#
# Horizontal probes tolerate a lot of variance because different users
# legitimately have different amounts of data on their profile / dashboard /
# resource page. The goal here is just to rule out obvious stubs (auth walls,
# 404s, tiny access-denied templates), not to prove the pages match.
#
# Missing-auth probes are stricter: if a URL is truly ungated, the unauth
# response should look nearly identical to the auth one.
_HORIZONTAL_SIMILAR_RATIO = 0.5
_MISSING_AUTH_SIMILAR_RATIO = 0.85


@dataclass(frozen=True)
class _Candidate:
    """One occurrence of a numeric ID in a URL — either a path segment or a
    query-parameter value. Templates are deduped so /user/1 and /user/2 don't
    produce two candidates for the same endpoint."""
    baseline_url: str
    id_value: int
    kind: str      # "path" | "param"
    location: str  # path-segment index (as str) for path, param name for param
    template: str  # e.g. http://host/user/{id} or http://host/thing?id={id}


def _length_ratio(a: int, b: int) -> float:
    if max(a, b) == 0:
        return 1.0
    return min(a, b) / max(a, b)


def _swap_id(cand: _Candidate, new_id: int) -> str:
    parsed = urlparse(cand.baseline_url)
    if cand.kind == "path":
        segments = parsed.path.split("/")
        segments[int(cand.location)] = str(new_id)
        return urlunparse(parsed._replace(path="/".join(segments)))
    pairs = [
        (k, str(new_id) if k == cand.location else v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def _extract_candidates(ctx: "ScanContext") -> list[_Candidate]:
    candidates: list[_Candidate] = []
    seen_templates: set[str] = set()

    for url in ctx.crawl.visited:
        parsed = urlparse(url)
        segments = parsed.path.split("/")
        for i, seg in enumerate(segments):
            if not (seg.isdigit() and int(seg) > 0):
                continue
            template_segments = list(segments)
            template_segments[i] = "{id}"
            template = urlunparse(parsed._replace(path="/".join(template_segments)))
            if template in seen_templates:
                continue
            seen_templates.add(template)
            candidates.append(_Candidate(
                baseline_url=url, id_value=int(seg), kind="path",
                location=str(i), template=template,
            ))

    for purl in ctx.crawl.param_urls:
        parsed = urlparse(purl.url)
        for name, value in purl.params:
            if not (value.isdigit() and int(value) > 0):
                continue
            template = (
                f"{urlunparse(parsed._replace(query=''))}?{name}={{id}}"
            )
            if template in seen_templates:
                continue
            seen_templates.add(template)
            candidates.append(_Candidate(
                baseline_url=purl.url, id_value=int(value), kind="param",
                location=name, template=template,
            ))

    return candidates


class IdorModule(Module):
    name: ClassVar[str] = "idor"
    description: ClassVar[str] = (
        "Detect insecure direct object references by enumerating adjacent IDs "
        "as the authenticated user, and by re-fetching the same URLs with no "
        "session cookie to check for missing authentication."
    )

    def run(self, ctx: "ScanContext") -> list[Finding]:
        candidates = _extract_candidates(ctx)
        if not candidates:
            log.info("idor: no numeric-ID URLs found in crawl")
            return []
        log.info("idor: %d ID-bearing URL template(s) to probe", len(candidates))

        findings: list[Finding] = []
        for cand in candidates:
            try:
                baseline = ctx.session.get(cand.baseline_url)
            except Exception as e:
                log.debug("idor: baseline GET failed for %s: %s", cand.baseline_url, e)
                continue
            if baseline.status_code != 200 or not baseline.text:
                continue

            horizontal = self._check_horizontal(ctx, cand, baseline.text)
            if horizontal is not None:
                findings.append(horizontal)
            missing = self._check_missing_auth(ctx, cand, baseline.text)
            if missing is not None:
                findings.append(missing)
        return findings

    # ---- horizontal enumeration --------------------------------------------

    def _check_horizontal(
        self, ctx: "ScanContext", cand: _Candidate, baseline_body: str,
    ) -> Finding | None:
        for offset in _ID_OFFSETS:
            new_id = cand.id_value + offset
            if new_id <= 0:
                continue
            probe_url = _swap_id(cand, new_id)
            try:
                resp = ctx.session.get(probe_url)
            except Exception as e:
                log.debug("idor: probe GET failed for %s: %s", probe_url, e)
                continue
            if resp.status_code != 200:
                continue
            body = resp.text
            # Identical body means the endpoint ignores the ID (or serves a
            # fixed page) — that's not IDOR. We want *distinct* content of
            # comparable size, which proves a different resource was returned.
            if body == baseline_body:
                continue
            ratio = _length_ratio(len(baseline_body), len(body))
            if ratio < _HORIZONTAL_SIMILAR_RATIO:
                continue
            return Finding(
                module=self.name,
                severity=Severity.HIGH,
                title=f"Horizontal IDOR at {cand.template}",
                url=probe_url,
                parameter=cand.location if cand.kind == "param" else None,
                payload=f"id {cand.id_value} → {new_id}",
                evidence=(
                    f"authenticated GET of a neighboring ID returned 200 with "
                    f"distinct content of comparable shape "
                    f"(baseline={len(baseline_body)}, probe={len(body)}, ratio={ratio:.3f})"
                ),
                remediation=(
                    "Enforce ownership / role checks on every resource lookup — "
                    "don't rely on ID unpredictability. Verify the current user "
                    "is authorized for the requested resource before returning it."
                ),
            )
        return None

    # ---- auth vs unauth ----------------------------------------------------

    def _check_missing_auth(
        self, ctx: "ScanContext", cand: _Candidate, baseline_body: str,
    ) -> Finding | None:
        # Use a fresh session (no cookies from the authenticated scan) so we
        # can tell whether the URL is gated behind login at all.
        try:
            resp = requests.get(
                cand.baseline_url,
                timeout=ctx.session.timeout,
                headers={"User-Agent": USER_AGENT},
                allow_redirects=False,
            )
        except Exception as e:
            log.debug("idor: unauth GET failed for %s: %s", cand.baseline_url, e)
            return None
        if resp.status_code != 200:
            return None
        ratio = _length_ratio(len(baseline_body), len(resp.text))
        if ratio < _MISSING_AUTH_SIMILAR_RATIO:
            return None
        return Finding(
            module=self.name,
            severity=Severity.MEDIUM,
            title=f"Missing authentication at {cand.template}",
            url=cand.baseline_url,
            parameter=cand.location if cand.kind == "param" else None,
            evidence=(
                f"same URL served comparable content ({len(resp.text)} bytes) "
                f"with no session cookie — ratio to authenticated response: {ratio:.3f}"
            ),
            remediation=(
                "Gate resource endpoints behind an authentication check. If the "
                "resource is intentionally public, this finding can be ignored."
            ),
        )