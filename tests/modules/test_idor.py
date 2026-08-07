from __future__ import annotations

import responses

from web_vuln_scanner.crawl import ParamUrl
from web_vuln_scanner.findings import Severity
from web_vuln_scanner.modules.idor import IdorModule

# Two ~3KB bodies that differ but have identical length — proves the module
# doesn't require lengths to match exactly, just to be same-shape.
ALICE_BODY = "<html><body>" + ("a" * 3000) + "</body></html>"
BOB_BODY = "<html><body>" + ("b" * 3000) + "</body></html>"

LOGIN_STUB = "<html><body>Please <a href='/login'>log in</a></body></html>"


def test_horizontal_idor_path_id(mocked_responses, make_ctx):
    """/user/42 (baseline) and /user/43 both return substantive 200s with
    distinct content → HIGH IDOR."""
    mocked_responses.add(
        responses.GET, "http://example.test/user/42", body=ALICE_BODY, status=200
    )
    mocked_responses.add(
        responses.GET, "http://example.test/user/43", body=BOB_BODY, status=200
    )

    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.append("http://example.test/user/42")

    findings = IdorModule().run(ctx)
    horizontal = [f for f in findings if "Horizontal" in f.title]
    assert len(horizontal) == 1
    f = horizontal[0]
    assert f.severity == Severity.HIGH
    assert f.url == "http://example.test/user/43"
    assert "id 42 → 43" in f.payload


def test_horizontal_idor_query_param(mocked_responses, make_ctx):
    """?id=1 baseline and ?id=2 return distinct same-shape content → HIGH IDOR."""
    mocked_responses.add(
        responses.GET, "http://example.test/order",
        match=[responses.matchers.query_param_matcher({"id": "1"})],
        body=ALICE_BODY, status=200,
    )
    mocked_responses.add(
        responses.GET, "http://example.test/order",
        match=[responses.matchers.query_param_matcher({"id": "2"})],
        body=BOB_BODY, status=200,
    )
    # Neighbor probes (id-1=0 is skipped; id+5=6 hit)
    mocked_responses.add(
        responses.GET, "http://example.test/order",
        match=[responses.matchers.query_param_matcher({"id": "6"})],
        status=404,
    )

    ctx = make_ctx("http://example.test")
    ctx.crawl.param_urls.append(
        ParamUrl(url="http://example.test/order?id=1", params=(("id", "1"),))
    )

    findings = IdorModule().run(ctx)
    horizontal = [f for f in findings if "Horizontal" in f.title]
    assert len(horizontal) == 1
    assert horizontal[0].parameter == "id"


def test_no_finding_when_neighbor_returns_404(mocked_responses, make_ctx):
    mocked_responses.add(
        responses.GET, "http://example.test/user/42", body=ALICE_BODY, status=200
    )
    # All neighbors 404 → no horizontal finding.
    for nid in (41, 43, 37, 47):
        mocked_responses.add(
            responses.GET, f"http://example.test/user/{nid}", status=404
        )

    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.append("http://example.test/user/42")

    findings = IdorModule().run(ctx)
    assert not any("Horizontal" in f.title for f in findings)


def test_no_finding_when_neighbor_returns_login_stub(mocked_responses, make_ctx):
    mocked_responses.add(
        responses.GET, "http://example.test/user/42", body=ALICE_BODY, status=200
    )
    # Neighbor returns 200 but a tiny "please log in" page — below similarity threshold.
    for nid in (41, 43, 37, 47):
        mocked_responses.add(
            responses.GET, f"http://example.test/user/{nid}", body=LOGIN_STUB, status=200
        )

    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.append("http://example.test/user/42")

    findings = IdorModule().run(ctx)
    assert not any("Horizontal" in f.title for f in findings)


def test_missing_auth_detected(mocked_responses, make_ctx):
    """Unauth response for the baseline URL is same-shape as auth → MEDIUM missing-auth."""
    # Both auth and unauth requests hit the same mock (responses lib doesn't
    # discriminate by cookies), so returning the same body simulates a URL
    # served without an auth gate.
    mocked_responses.add(
        responses.GET, "http://example.test/user/42", body=ALICE_BODY, status=200
    )
    for nid in (41, 43, 37, 47):
        mocked_responses.add(
            responses.GET, f"http://example.test/user/{nid}", status=404
        )

    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.append("http://example.test/user/42")

    findings = IdorModule().run(ctx)
    missing = [f for f in findings if "Missing authentication" in f.title]
    assert len(missing) == 1
    assert missing[0].severity == Severity.MEDIUM


def test_no_finding_when_no_numeric_ids(mocked_responses, make_ctx):
    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.extend([
        "http://example.test/",
        "http://example.test/about",
        "http://example.test/contact-us",
    ])

    findings = IdorModule().run(ctx)
    assert findings == []


def test_dedup_by_template(mocked_responses, make_ctx):
    """/user/1 and /user/2 in the crawl should produce one candidate template,
    not two — otherwise every visited resource of the same kind would multiply
    the request count."""
    # /user/1 = valid (first in crawl → the chosen baseline).
    mocked_responses.add(
        responses.GET, "http://example.test/user/1", body=ALICE_BODY, status=200
    )
    # /user/2 would be probed as a *neighbor* of the /user/1 baseline (offset
    # +1). If templates weren't deduped, /user/2 would ALSO be a baseline and
    # its own neighbor set would be probed, doubling the request count.
    mocked_responses.add(
        responses.GET, "http://example.test/user/2", body=BOB_BODY, status=200
    )
    for nid in (6,):  # +5; -1=0 and -5=-4 are skipped
        mocked_responses.add(
            responses.GET, f"http://example.test/user/{nid}", status=404
        )

    ctx = make_ctx("http://example.test")
    ctx.crawl.visited.extend([
        "http://example.test/user/1",
        "http://example.test/user/2",
    ])

    IdorModule().run(ctx)
    urls_hit = [c.request.url for c in mocked_responses.calls]
    # /user/1 should appear exactly twice: once as baseline (auth) and once as
    # the unauth cross-check. If /user/2 were also treated as its own baseline,
    # we'd see it hit as a baseline too — but it should only appear once, as
    # /user/1's neighbor probe.
    assert urls_hit.count("http://example.test/user/1") == 2
    assert urls_hit.count("http://example.test/user/2") == 1