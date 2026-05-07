from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from ..crawl import Form, ParamUrl
from ..findings import Finding, Severity
from .base import Module

if TYPE_CHECKING:
    from ..scanner import ScanContext

log = logging.getLogger(__name__)

# Common DB error fingerprints. Kept loose on purpose — false positives are
# still investigable, false negatives mean a missed vuln.
_ERROR_FINGERPRINTS = [
    # SQLite
    re.compile(r"SQLite3?::SQLException", re.I),
    re.compile(r"sqlite3\.OperationalError", re.I),
    re.compile(r"unrecognized token", re.I),
    re.compile(r'near ".*?": syntax error', re.I),
    # MySQL / MariaDB
    re.compile(r"You have an error in your SQL syntax", re.I),
    re.compile(r"MySQL server version", re.I),
    re.compile(r"mysql_fetch_", re.I),
    re.compile(r"MariaDB server", re.I),
    # PostgreSQL
    re.compile(r"PSQLException", re.I),
    re.compile(r"pg_query\(\)", re.I),
    re.compile(r"unterminated quoted string", re.I),
    re.compile(r"syntax error at or near", re.I),
    # MSSQL
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"Microsoft OLE DB Provider", re.I),
    # Oracle
    re.compile(r"ORA-\d{5}", re.I),
    # Generic Python tracebacks that often surface DB errors in dev
    re.compile(r"OperationalError:", re.I),
    re.compile(r"ProgrammingError:", re.I),
]

ERROR_PAYLOADS = ["'", "' OR '1'='1"]

# Each pair is (true-condition, false-condition). We test both AND-based and
# OR-based payloads because a search-style endpoint with an empty/permissive
# baseline reacts to OR injection (TRUE expands the result set, FALSE matches
# baseline) while a row-lookup endpoint reacts to AND injection (TRUE matches
# baseline, FALSE narrows it). Detection is symmetric — see _is_boolean_blind.
BOOLEAN_PAYLOAD_PAIRS: list[tuple[str, str]] = [
    ("' OR '1'='1", "' OR '1'='2"),
    ("' AND '1'='1", "' AND '1'='2"),
]

# Form input types we should not treat as injection targets.
_SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file", "hidden"}

# Hints that a form is a search/lookup rather than a registration/login flow.
_SEARCH_NAME_HINTS = {"q", "query", "search", "s", "keyword", "keywords", "term"}


@dataclass
class _ErrorMatch:
    pattern: str
    snippet: str


def _find_error(body: str) -> _ErrorMatch | None:
    for pat in _ERROR_FINGERPRINTS:
        m = pat.search(body)
        if m:
            start = max(0, m.start() - 40)
            end = min(len(body), m.end() + 80)
            return _ErrorMatch(pattern=pat.pattern, snippet=body[start:end].strip())
    return None


def _length_ratio(a: int, b: int) -> float:
    if max(a, b) == 0:
        return 1.0
    return min(a, b) / max(a, b)


def _looks_like_search_form(form: Form) -> bool:
    # A form with a password field is almost certainly registration / login /
    # password change — submitting garbage spams it with no useful injection
    # surface. Skip unless the caller explicitly opts in.
    if any(i.type == "password" for i in form.inputs):
        return False
    for inp in form.inputs:
        if inp.type == "search":
            return True
        if inp.name.lower() in _SEARCH_NAME_HINTS:
            return True
    # Fallback: a form with exactly one injectable text-like input is
    # overwhelmingly a search/lookup (single-field filter, go-to-page, etc.).
    text_inputs = [i for i in form.inputs if i.type not in _SKIP_INPUT_TYPES]
    return len(text_inputs) == 1


class SqlInjectionModule(Module):
    name: ClassVar[str] = "sqli"
    description: ClassVar[str] = "Detect SQL injection via error fingerprints and boolean-blind comparison."

    BOOLEAN_SAME_THRESHOLD = 0.97   # response considered "same" as baseline
    BOOLEAN_DIFF_THRESHOLD = 0.90   # responses considered "different" if ratio below this

    def run(self, ctx: "ScanContext") -> list[Finding]:
        findings: list[Finding] = []
        for purl in ctx.crawl.param_urls:
            findings.extend(self._test_param_url(ctx, purl))

        test_all_forms = bool(ctx.options.get("test_all_forms", False))
        for form in ctx.crawl.forms:
            if not test_all_forms and not _looks_like_search_form(form):
                log.info(
                    "sqli: skipping non-search form %s %s (use --test-all-forms to include)",
                    form.method.upper(), form.action,
                )
                continue
            findings.extend(self._test_form(ctx, form))
        return findings

    # ---- query-param URLs ---------------------------------------------------

    def _test_param_url(self, ctx: "ScanContext", purl: ParamUrl) -> list[Finding]:
        findings: list[Finding] = []
        baseline_params = purl.as_dict()
        try:
            baseline = ctx.session.get(purl.url)
        except Exception as e:
            log.debug("sqli: baseline GET failed for %s: %s", purl.url, e)
            return findings
        baseline_body = baseline.text

        for name in purl.param_names:
            finding = self._probe_param(
                ctx,
                method="GET",
                target=purl.url.split("?")[0],
                base_payload=baseline_params,
                param_name=name,
                baseline_body=baseline_body,
                send=lambda payload: ctx.session.get(purl.url.split("?")[0], params=payload),
            )
            if finding:
                findings.append(finding)
        return findings

    # ---- forms --------------------------------------------------------------

    def _test_form(self, ctx: "ScanContext", form: Form) -> list[Finding]:
        findings: list[Finding] = []
        baseline_data = {i.name: i.value for i in form.inputs}
        injectable = [i for i in form.inputs if i.type not in _SKIP_INPUT_TYPES]
        if not injectable:
            return findings

        try:
            baseline = ctx.session.request(form.method.upper(), form.action, **self._req_kwargs(form.method, baseline_data))
        except Exception as e:
            log.debug("sqli: baseline form submit failed for %s: %s", form.action, e)
            return findings
        baseline_body = baseline.text

        for inp in injectable:
            finding = self._probe_param(
                ctx,
                method=form.method.upper(),
                target=form.action,
                base_payload=baseline_data,
                param_name=inp.name,
                baseline_body=baseline_body,
                send=lambda payload: ctx.session.request(
                    form.method.upper(), form.action, **self._req_kwargs(form.method, payload)
                ),
            )
            if finding:
                findings.append(finding)
        return findings

    @staticmethod
    def _req_kwargs(method: str, payload: dict) -> dict:
        return {"params": payload} if method.lower() == "get" else {"data": payload}

    # ---- core per-parameter probe ------------------------------------------

    def _probe_param(
        self,
        ctx: "ScanContext",
        method: str,
        target: str,
        base_payload: dict[str, str],
        param_name: str,
        baseline_body: str,
        send,
    ) -> Finding | None:
        original = base_payload.get(param_name, "")

        # 1. Error-based.
        for payload in ERROR_PAYLOADS:
            mutated = dict(base_payload)
            mutated[param_name] = original + payload
            try:
                resp = send(mutated)
            except Exception as e:
                log.debug("sqli: error-payload request failed (%s=%r): %s", param_name, payload, e)
                continue
            match = _find_error(resp.text)
            if match and not _find_error(baseline_body):
                return Finding(
                    module=self.name,
                    severity=Severity.HIGH,
                    title=f"SQL injection (error-based) in `{param_name}`",
                    url=target,
                    parameter=param_name,
                    payload=payload,
                    evidence=f"matched /{match.pattern}/ — ...{match.snippet}...",
                    remediation="Use parameterized queries / prepared statements; never concatenate user input into SQL.",
                )

        # 2. Boolean-blind. Send every payload up-front and look at the whole
        # set, not just within-pair. On a `LIKE '%' .. '%'` search query, an OR
        # tautology and OR contradiction both reduce to "match all rows" (the
        # leading `LIKE '%'` already does), so within-pair lengths are equal —
        # a within-pair check would miss it. The robust signal is *cross-pair*
        # divergence: if AND-payloads and OR-payloads produce noticeably
        # different response sizes, the input is being interpreted as a SQL
        # operator. Plain text search of the literal payload string would not
        # care which keyword appeared.
        samples: dict[tuple[str, str], int] = {}
        for true_payload, false_payload in BOOLEAN_PAYLOAD_PAIRS:
            for label, payload in (("true", true_payload), ("false", false_payload)):
                try:
                    resp = send({**base_payload, param_name: original + payload})
                except Exception as e:
                    log.debug("sqli: boolean-blind request failed for %s: %s", param_name, e)
                    continue
                samples[(payload, label)] = len(resp.text)

        baseline_len = len(baseline_body)
        if not self._has_boolean_blind_signal(baseline_len, samples):
            return None

        min_len = min(samples.values())
        max_len = max(samples.values())
        true_payload, false_payload, true_len, false_len = self._pick_evidence_pair(samples)
        sample_summary = ", ".join(
            f"{payload}({label})={length}"
            for (payload, label), length in samples.items()
        )
        return Finding(
            module=self.name,
            severity=Severity.HIGH,
            title=f"SQL injection (boolean-blind) in `{param_name}`",
            url=target,
            parameter=param_name,
            payload=f"true={true_payload!r} false={false_payload!r}",
            evidence=(
                f"baseline={baseline_len}; probes: {sample_summary}; "
                f"max-divergence ratio={_length_ratio(min_len, max_len):.3f} "
                f"(below {self.BOOLEAN_DIFF_THRESHOLD} → SQL-operator-dependent response)"
            ),
            remediation="Use parameterized queries / prepared statements; never concatenate user input into SQL.",
        )

    def _has_boolean_blind_signal(
        self, baseline_len: int, samples: dict[tuple[str, str], int]
    ) -> bool:
        if len(samples) < 2:
            return False
        lengths = list(samples.values())
        # All probe responses similar → input not interpreted, or query is
        # broken identically by every payload → no usable boolean signal.
        if _length_ratio(min(lengths), max(lengths)) >= self.BOOLEAN_DIFF_THRESHOLD:
            return False
        # Require at least one probe to also diverge from baseline. Without
        # this, we'd flag endpoints where every probe shifts the response by
        # the same amount (e.g. echoing the param value verbatim).
        return any(
            _length_ratio(baseline_len, length) < self.BOOLEAN_DIFF_THRESHOLD
            for length in lengths
        )

    @staticmethod
    def _pick_evidence_pair(
        samples: dict[tuple[str, str], int],
    ) -> tuple[str, str, int, int]:
        """Choose the (true_payload, false_payload, true_len, false_len) tuple
        that best illustrates the divergence. Prefer a pair from the same
        payload family with a real within-pair gap; otherwise fall back to the
        OR family pinned to the global min/max."""
        best: tuple[str, str, int, int] | None = None
        best_gap = 0
        for true_payload, false_payload in BOOLEAN_PAYLOAD_PAIRS:
            true_len = samples.get((true_payload, "true"))
            false_len = samples.get((false_payload, "false"))
            if true_len is None or false_len is None:
                continue
            gap = abs(true_len - false_len)
            if gap > best_gap:
                best_gap = gap
                best = (true_payload, false_payload, true_len, false_len)
        if best is not None:
            return best
        # No within-pair gap (e.g. LIKE-wildcard absorbs both sides). Synthesize
        # a pair so the evidence line still reflects the cross-pair divergence.
        true_payload, false_payload = BOOLEAN_PAYLOAD_PAIRS[0]
        true_len = samples.get((true_payload, "true"), max(samples.values()))
        false_len = samples.get((false_payload, "false"), min(samples.values()))
        return true_payload, false_payload, true_len, false_len
