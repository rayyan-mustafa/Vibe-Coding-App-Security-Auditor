import ipaddress

import pytest

from sensors.ssrf import SSRFError, blocked_reason, parse_ip_literal, resolve_public, validate_url


def res(table):
    return lambda h: table[h]


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.1.2.3", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "100.127.255.255", "0.0.0.0", "224.0.0.1", "255.255.255.255",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.1.1.1", "::ffff:169.254.169.254",
    "64:ff9b::7f00:1", "2002:7f00:1::", "2001:db8::1",
])
def test_blocked_ranges(ip):
    assert blocked_reason(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "100.63.255.255",
                                "172.15.0.1", "172.32.0.1", "2606:4700:4700::1111",
                                "::ffff:8.8.8.8"])
def test_public_allowed(ip):
    assert blocked_reason(ipaddress.ip_address(ip)) is None


@pytest.mark.parametrize("host,expect", [
    ("2130706433", "127.0.0.1"), ("0x7f000001", "127.0.0.1"), ("0x7f.1", "127.0.0.1"),
    ("017700000001", "127.0.0.1"), ("127.1", "127.0.0.1"), ("[::1]", "::1")])
def test_numeric_host_tricks_normalised(host, expect):
    assert str(parse_ip_literal(host)) == expect
    with pytest.raises(SSRFError):
        resolve_public(host, res({}))


def test_names_resolved_before_use_and_all_answers_checked():
    assert [str(a) for a in resolve_public("ok.example", res({"ok.example": ["93.184.216.34"]}))]
    for bad in (["127.0.0.1"], ["93.184.216.34", "10.0.0.1"], ["::1"],
                ["::ffff:169.254.169.254"]):
        with pytest.raises(SSRFError):
            resolve_public("evil.example", res({"evil.example": bad}))


def test_unresolvable_empty_and_non_ip_answers_rejected():
    def boom(h):
        raise OSError("nxdomain")
    with pytest.raises(SSRFError):
        resolve_public("nx.example", boom)
    with pytest.raises(SSRFError):
        resolve_public("e.example", res({"e.example": []}))
    with pytest.raises(SSRFError):
        resolve_public("e.example", res({"e.example": ["not-an-ip"]}))


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "foo.localhost", "db.internal",
                                  "printer.local", "localhost."])
def test_local_names_rejected_without_dns(host):
    def never(h):
        raise AssertionError("must not resolve")
    with pytest.raises(SSRFError):
        resolve_public(host, never)


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://a.example/", "gopher://a.example/", "javascript:alert(1)",
    "http://user:pw@a.example/", "http://a.example:22/", "http://a.example:6379/",
    "http:///nohost", "http://a.example:99999/"])
def test_bad_urls(url):
    with pytest.raises(SSRFError):
        validate_url(url, res({"a.example": ["93.184.216.34"]}))


def test_validate_ok():
    p, ips = validate_url("https://a.example:8443/x?y=1", res({"a.example": ["93.184.216.34"]}))
    assert p.hostname == "a.example" and str(ips[0]) == "93.184.216.34"
