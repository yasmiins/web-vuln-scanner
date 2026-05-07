from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import responses

from web_vuln_scanner.crawl import Form, FormInput, ParamUrl
from web_vuln_scanner.findings import Severity
from web_vuln_scanner.modules.sqli import SqlInjectionModule

NORMAL_BODY = "<html><body><h1>Post 1</h1><p>Hello.</p></body></html>"
SQLITE_ERROR_BODY = (
    "<html><body><pre>sqlite3.OperationalError: "
    'near "\'": syntax error</pre></body></html>'
)


def _query_value(request, name):
    return parse_qs(urlparse(request.url).query).get(name, [None])[0]


def test_detects_sqlite_error(mocked_responses, make_ctx):
    """A `'` payload that triggers a sqlite error → one HIGH finding."""

    def handler(request):
        id_value = _query_value(request, "id")
        if id_value == "1":
            return (200, {}, NORMAL_BODY)
        # Any tampered payload triggers the error in this fake app.
        return (500, {}, SQLITE_ERROR_BODY)

    mocked_responses.add_callback(
        responses.GET, "http://example.test/post", callback=handler
    )

    ctx = make_ctx(
        "http://example.test",
        param_urls=[ParamUrl(url="http://example.test/post?id=1", params=(("id", "1"),))],
    )

    findings = SqlInjectionModule().run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.parameter == "id"
    assert "error-based" in f.title
    assert "sqlite3.OperationalError" in f.evidence or "syntax error" in f.evidence


def test_no_finding_on_clean_param(mocked_responses, make_ctx):
    """All responses identical, no error fingerprints → no findings."""

    mocked_responses.add_callback(
        responses.GET,
        "http://example.test/post",
        callback=lambda req: (200, {}, NORMAL_BODY),
    )

    ctx = make_ctx(
        "http://example.test",
        param_urls=[ParamUrl(url="http://example.test/post?id=1", params=(("id", "1"),))],
    )

    findings = SqlInjectionModule().run(ctx)
    assert findings == []


def test_boolean_blind_detected(mocked_responses, make_ctx):
    """true-payload matches baseline length, false-payload differs → finding."""

    long_body = NORMAL_BODY + ("x" * 500)
    short_body = "<html><body>not found</body></html>"

    def handler(request):
        id_value = _query_value(request, "id")
        if id_value == "1":
            return (200, {}, long_body)
        if id_value and id_value.endswith("' AND '1'='1"):
            return (200, {}, long_body)
        if id_value and id_value.endswith("' AND '1'='2"):
            return (200, {}, short_body)
        # OR payloads and error payloads ('): respond with normal body so
        # neither the OR boolean-blind pair nor the error-based phase fires.
        return (200, {}, long_body)

    mocked_responses.add_callback(
        responses.GET, "http://example.test/post", callback=handler
    )

    ctx = make_ctx(
        "http://example.test",
        param_urls=[ParamUrl(url="http://example.test/post?id=1", params=(("id", "1"),))],
    )

    findings = SqlInjectionModule().run(ctx)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "boolean-blind" in findings[0].title
    assert findings[0].parameter == "id"


def test_boolean_blind_or_pair_detected(mocked_responses, make_ctx):
    """Search-style endpoint: empty baseline, OR-tautology returns ALL rows.

    Mirrors the smoke-test signal — baseline ~2444 bytes, ' OR '1'='1 ~3459
    bytes — that the previous AND-only logic missed.
    """
    baseline_body = "<html><body>" + ("b" * 2400) + "</body></html>"   # ~2444
    expanded_body = "<html><body>" + ("b" * 3400) + "</body></html>"   # ~3459

    def handler(request):
        q = _query_value(request, "q") or ""
        if q.endswith("' OR '1'='1"):
            return (200, {}, expanded_body)
        # Empty baseline, OR_FALSE, AND_TRUE/AND_FALSE all return baseline.
        # Error payloads return baseline too so the error phase doesn't fire.
        return (200, {}, baseline_body)

    mocked_responses.add_callback(
        responses.GET, "http://example.test/search", callback=handler
    )

    ctx = make_ctx(
        "http://example.test",
        param_urls=[ParamUrl(url="http://example.test/search?q=", params=(("q", ""),))],
    )

    findings = SqlInjectionModule().run(ctx)
    assert len(findings) == 1
    assert "boolean-blind" in findings[0].title
    assert findings[0].parameter == "q"
    assert "OR '1'='1" in findings[0].payload


def test_form_input_tested(mocked_responses, make_ctx):
    """A POST form input that errors on injection → one HIGH finding."""

    def handler(request):
        body = request.body or ""
        # Decode urlencoded body to check the q param.
        params = parse_qs(body)
        q = params.get("q", [""])[0]
        if q == "":
            return (200, {}, NORMAL_BODY)
        return (500, {}, SQLITE_ERROR_BODY)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/search", callback=handler
    )

    form = Form(
        action="http://example.test/search",
        method="post",
        inputs=(
            FormInput(name="q", value="", type="text"),
            FormInput(name="submit", value="Go", type="submit"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])

    findings = SqlInjectionModule().run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.parameter == "q"
    assert f.url == "http://example.test/search"


def test_skips_non_text_inputs(mocked_responses, make_ctx):
    """Hidden / file / submit inputs should not be probed with payloads.

    The handler always returns NORMAL_BODY, so the module has no error or
    boolean signal to fire on — a finding here would mean the module probed a
    field it shouldn't have.
    """

    def handler(request):
        return (200, {}, NORMAL_BODY)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/upload", callback=handler
    )

    form = Form(
        action="http://example.test/upload",
        method="post",
        inputs=(
            FormInput(name="title", value="hi", type="text"),
            FormInput(name="csrf", value="abc", type="hidden"),
            FormInput(name="file", value="", type="file"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])

    findings = SqlInjectionModule().run(ctx)
    assert findings == []


def test_skips_registration_like_form_by_default(mocked_responses, make_ctx):
    """Forms with a password field should not be probed unless opted in."""
    seen = []

    def handler(request):
        seen.append(request.body)
        return (500, {}, SQLITE_ERROR_BODY)  # would fire if it ran

    mocked_responses.add_callback(
        responses.POST, "http://example.test/register", callback=handler
    )

    form = Form(
        action="http://example.test/register",
        method="post",
        inputs=(
            FormInput(name="username", value="", type="text"),
            FormInput(name="email", value="", type="email"),
            FormInput(name="password", value="", type="password"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])

    findings = SqlInjectionModule().run(ctx)
    assert findings == []
    assert seen == []  # not even baseline submitted


def test_test_all_forms_includes_registration(mocked_responses, make_ctx):
    """With test_all_forms=True, even password-bearing forms are probed."""

    def handler(request):
        body = request.body or ""
        if "username=" in body and "%27" in body:  # any payload-bearing submit
            return (500, {}, SQLITE_ERROR_BODY)
        return (200, {}, NORMAL_BODY)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/register", callback=handler
    )

    form = Form(
        action="http://example.test/register",
        method="post",
        inputs=(
            FormInput(name="username", value="", type="text"),
            FormInput(name="password", value="", type="password"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    ctx.options["test_all_forms"] = True

    findings = SqlInjectionModule().run(ctx)
    assert any(f.parameter == "username" for f in findings)
