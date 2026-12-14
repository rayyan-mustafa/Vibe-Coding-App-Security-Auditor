import httpx

from sensors.verify import _candidates, check_dns, verify_ownership

TOK = "tok_abcdefghijklmnopqrstuvwx"
RES = lambda h: ["93.184.216.34"]


def site(handler):
    return httpx.MockTransport(handler)


def test_dns_txt_on_host_or_parent():
    rec = {"app.example.com": [], "example.com": [f"launch-auditor-verify={TOK}"]}
    assert check_dns("app.example.com", TOK, lambda n: rec.get(n, []))
    assert not check_dns("app.example.com", "wrong", lambda n: rec.get(n, []))
    assert not check_dns("app.example.com", TOK, lambda n: [])


def test_candidates_stop_at_two_labels():
    assert _candidates("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert _candidates("example.com") == ["example.com"]


def test_dns_path_makes_no_http_request():
    seen = []
    r = verify_ownership("https://app.example.com", TOK, resolver=RES,
                         lookup=lambda n: [f"launch-auditor-verify={TOK}"],
                         transport=site(lambda q: seen.append(q) or httpx.Response(404)))
    assert r["verified"] and r["method"] == "dns_txt" and seen == []


def test_well_known_ok():
    def h(q):
        assert q.url.path == f"/.well-known/launch-auditor-{TOK}.txt"
        return httpx.Response(200, text=TOK + "\n", headers={"content-type": "text/plain"})
    r = verify_ownership("https://app.example.com", TOK, resolver=RES, lookup=lambda n: [],
                         transport=site(h))
    assert r["verified"] and r["method"] == "well_known"


def test_reflecting_catch_all_page_does_not_verify():
    # SPA that answers 200 to every path and echoes the URL: must NOT pass
    h = lambda q: httpx.Response(200, text=f"<html>not found: {q.url.path}</html>",
                                 headers={"content-type": "text/html"})
    r = verify_ownership("https://app.example.com", TOK, resolver=RES, lookup=lambda n: [],
                         transport=site(h))
    assert not r["verified"]
    # even as text/plain, a body that merely contains the token is not exact
    h2 = lambda q: httpx.Response(200, text=f"nope {TOK}", headers={"content-type": "text/plain"})
    assert not verify_ownership("https://app.example.com", TOK, resolver=RES, lookup=lambda n: [],
                                transport=site(h2))["verified"]


def test_wrong_status_and_blocked_host():
    r = verify_ownership("https://app.example.com", TOK, resolver=RES, lookup=lambda n: [],
                         transport=site(lambda q: httpx.Response(404)))
    assert not r["verified"]
    r = verify_ownership("https://intranet.example.com", TOK, resolver=lambda h: ["10.0.0.1"],
                         lookup=lambda n: [], transport=site(lambda q: httpx.Response(200)))
    assert not r["verified"] and "resolves to" in r["detail"]


def test_dns_failure_falls_back_to_well_known():
    def bad(n):
        raise RuntimeError("dns down")
    h = lambda q: httpx.Response(200, text=TOK, headers={"content-type": "text/plain"})
    assert verify_ownership("https://app.example.com", TOK, resolver=RES, lookup=bad,
                            transport=site(h))["verified"]
