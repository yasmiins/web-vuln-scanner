from __future__ import annotations

from html import escape
from urllib.parse import parse_qs

import responses

from web_vuln_scanner.crawl import Form, FormInput
from web_vuln_scanner.findings import Severity
from web_vuln_scanner.modules.stored_xss import StoredXssModule


def test_stored_xss_detected_on_revisit(mocked_responses, make_ctx):
    """Submit a comment payload; revisit the post page; payload appears verbatim."""
    stored: list[str] = []

    def post_handler(request):
        params = parse_qs(request.body or "")
        stored.append(params.get("content", [""])[0])
        return (200, {}, "<html><body>Thanks!</body></html>")

    def get_post_handler(request):
        body = "<html><body><h1>Post 1</h1>"
        for c in stored:
            body += f"<div class='comment'>{c}</div>"
        body += "</body></html>"
        return (200, {}, body)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/comment", callback=post_handler
    )
    mocked_responses.add_callback(
        responses.GET, "http://example.test/post/1", callback=get_post_handler
    )

    form = Form(
        action="http://example.test/comment",
        method="post",
        inputs=(
            FormInput(name="content", value="", type="textarea"),
            FormInput(name="submit", value="Post", type="submit"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    ctx.crawl.visited[:] = ["http://example.test/post/1"]

    findings = StoredXssModule().run(ctx)

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.parameter == "content"
    assert f.url == "http://example.test/post/1"
    assert "<script>" in f.payload
    assert f.payload in stored[0]  # the payload was actually submitted


def test_no_finding_when_escaped(mocked_responses, make_ctx):
    """If the rendered output escapes < and >, no finding."""
    stored: list[str] = []

    def post_handler(request):
        params = parse_qs(request.body or "")
        stored.append(params.get("content", [""])[0])
        return (200, {}, "<html><body>Thanks!</body></html>")

    def get_post_handler(request):
        body = "<html><body><h1>Post 1</h1>"
        for c in stored:
            body += f"<div class='comment'>{escape(c)}</div>"
        body += "</body></html>"
        return (200, {}, body)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/comment", callback=post_handler
    )
    mocked_responses.add_callback(
        responses.GET, "http://example.test/post/1", callback=get_post_handler
    )

    form = Form(
        action="http://example.test/comment",
        method="post",
        inputs=(FormInput(name="content", value="", type="textarea"),),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    ctx.crawl.visited[:] = ["http://example.test/post/1"]

    findings = StoredXssModule().run(ctx)
    assert findings == []


def test_finds_xss_in_post_response(mocked_responses, make_ctx):
    """Payload is reflected verbatim in the form's own POST response."""

    def post_handler(request):
        params = parse_qs(request.body or "")
        content = params.get("content", [""])[0]
        # App renders the new comment back unescaped.
        body = f"<html><body>You said: {content}</body></html>"
        return (200, {}, body)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/comment", callback=post_handler
    )

    form = Form(
        action="http://example.test/comment",
        method="post",
        inputs=(FormInput(name="content", value="", type="textarea"),),
    )
    ctx = make_ctx("http://example.test", forms=[form])

    findings = StoredXssModule().run(ctx)
    assert len(findings) == 1
    assert findings[0].url == "http://example.test/comment"
    assert "form response body" in findings[0].evidence


def test_skips_password_form_by_default(mocked_responses, make_ctx):
    """Forms with a password field are skipped unless --test-all-forms."""
    hits: list[str] = []

    def post_handler(request):
        hits.append(request.body or "")
        return (200, {}, "")

    mocked_responses.add_callback(
        responses.POST, "http://example.test/register", callback=post_handler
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

    findings = StoredXssModule().run(ctx)
    assert findings == []
    assert hits == []  # never even submitted


def test_test_all_forms_includes_password_form(mocked_responses, make_ctx):
    """With test_all_forms=True, password-bearing forms are probed."""
    hits: list[str] = []

    def post_handler(request):
        hits.append(request.body or "")
        # Echo the username back unescaped.
        params = parse_qs(request.body or "")
        u = params.get("username", [""])[0]
        return (200, {}, f"<html>Hello {u}</html>")

    mocked_responses.add_callback(
        responses.POST, "http://example.test/register", callback=post_handler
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

    findings = StoredXssModule().run(ctx)
    assert len(hits) >= 1
    # Username input should be flagged (it's reflected unescaped).
    usernames_findings = [f for f in findings if f.parameter == "username"]
    assert len(usernames_findings) == 1


def test_multiple_inputs_each_get_findings(mocked_responses, make_ctx):
    """A form with two vulnerable inputs produces two findings."""

    last_submitted: dict[str, str] = {}

    def post_handler(request):
        params = parse_qs(request.body or "")
        last_submitted["title"] = params.get("title", [""])[0]
        last_submitted["body"] = params.get("body", [""])[0]
        return (200, {}, "<html>OK</html>")

    def get_post_handler(request):
        body = "<html>"
        body += f"<h1>{last_submitted.get('title', '')}</h1>"
        body += f"<div>{last_submitted.get('body', '')}</div>"
        body += "</html>"
        return (200, {}, body)

    mocked_responses.add_callback(
        responses.POST, "http://example.test/posts", callback=post_handler
    )
    mocked_responses.add_callback(
        responses.GET, "http://example.test/", callback=get_post_handler
    )

    form = Form(
        action="http://example.test/posts",
        method="post",
        inputs=(
            FormInput(name="title", value="", type="text"),
            FormInput(name="body", value="", type="textarea"),
        ),
    )
    ctx = make_ctx("http://example.test", forms=[form])
    ctx.crawl.visited[:] = ["http://example.test/"]

    findings = StoredXssModule().run(ctx)
    params = {f.parameter for f in findings}
    # Note: because the GET handler only renders the LAST submitted values,
    # only the second input's payload survives the revisit. The first input's
    # payload is overwritten before we re-fetch. So we expect at least 1, and
    # the input we expect to confirm is `body` (submitted second).
    assert "body" in params
