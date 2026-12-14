import asyncio
import json

import httpx
import pytest

from demo_target import BASE_URL, PLANTED
from demo_target import site as demo
from engine.models import Evidence, RawFinding
from sensors.base import SensorContext, run_sensors
from sensors.client import GuardedClient
from sensors.dryrun import dry_run_client, dry_run_context
from sensors.s2_bundle import BundleSensor
from sensors.s3_rls import RlsSensor, project_allowed, tables_from_root
from sensors.s5_headers import HeadersSensor
from sensors.secretscan import decode_jwt_role, scan_text


def run(coro):
    return asyncio.run(coro)


async def _all(ctx, sensors):
    async with ctx.client:
        return await run_sensors(ctx, sensors)


def by_rule(fs):
    out = {}
    for f in fs:
        out.setdefault(f.rule_id, []).append(f)
    return out


@pytest.fixture(scope="module")
def web():
    ctx = dry_run_context()
    fs = run(_all(ctx, [HeadersSensor(), BundleSensor(), RlsSensor()]))
    return ctx, fs


def test_demo_target_has_at_least_12_planted_flaws():
    assert len(PLANTED) >= 12 and len({p[0] for p in PLANTED}) >= 12


def test_s5_finds_all_planted_header_and_cors_flaws(web):
    _, fs = web
    r = by_rule(fs)
    for rule in ("HDR-001", "HDR-002", "HDR-003", "HDR-004", "CORS-001"):
        assert len(r[rule]) == 1, rule
    assert r["CORS-001"][0].evidence.details["allow_origin"] == "reflected"


def test_s5_clean_site_has_no_findings():
    def good(req):
        return httpx.Response(200, text="ok", headers={
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=63072000",
            "x-content-type-options": "nosniff"})
    ctx = SensorContext(BASE_URL, GuardedClient(verified=True, resolver=demo.resolver,
                                                transport=httpx.MockTransport(good)))
    assert run(_all(ctx, [HeadersSensor()])) == []


def test_s5_wildcard_with_credentials_and_xfo_counts_as_framing_protection():
    def h(req):
        hd = {"x-frame-options": "DENY", "content-security-policy": "default-src 'self'",
              "strict-transport-security": "max-age=1", "x-content-type-options": "nosniff"}
        if req.headers.get("origin"):
            hd |= {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
        return httpx.Response(200, headers=hd)
    ctx = SensorContext(BASE_URL, GuardedClient(verified=True, resolver=demo.resolver,
                                                transport=httpx.MockTransport(h)))
    r = by_rule(run(_all(ctx, [HeadersSensor()])))
    assert set(r) == {"CORS-001"} and r["CORS-001"][0].evidence.details["allow_origin"] == "wildcard"


def test_s2_finds_three_bundle_secrets_with_roles(web):
    _, fs = web
    r = by_rule(fs)
    assert len(r["BUN-001"]) == 1 and r["BUN-001"][0].evidence.details["jwt_role"] == "service_role"
    assert len(r["BUN-003"]) == 1 and r["BUN-003"][0].evidence.details["jwt_role"] == "anon"
    assert len(r["BUN-002"]) == 1 and r["BUN-002"][0].evidence.secret_prefix == "sk_t"


def test_s2_ignores_uuid_hash_and_integrity_strings(web):
    _, fs = web
    assert not [f for f in fs if f.rule_id == "BUN-002" and f.evidence.details["kind"] == "generic"]
    hits = scan_text(demo.bundle_js())
    assert not any(h.value.startswith(("3f2b8c1e", "sha256-", "9c1e5f0a")) for h in hits)


def test_s2_only_same_origin_scripts_are_fetched(web):
    ctx, _ = web
    assert not any("cdn.other.example" in u for u in ctx.client.log)


def test_secrets_never_stored_in_findings(web):
    ctx, fs = web
    blob = json.dumps([f.model_dump(mode="json") for f in fs])
    for raw in (demo.make_jwt("anon"), demo.make_jwt("service_role"), demo.stripe_like()):
        assert raw not in blob
    assert ctx.shared["anon_key"] == demo.make_jwt("anon")      # only in memory, for S3
    for f in fs:
        assert isinstance(f, RawFinding) and isinstance(f.evidence, Evidence)


def test_s3_reads_only_names_and_flags_exactly_the_readable_tables(web):
    _, fs = web
    rls = [f for f in fs if f.rule_id == "RLS-001"]
    assert sorted(f.asset.ref for f in rls) == ["public.orders", "public.profiles"]
    prof = next(f for f in rls if f.asset.ref == "public.profiles")
    assert prof.evidence.columns == ["id", "email", "phone"] and prof.evidence.readable
    blob = json.dumps([f.model_dump(mode="json") for f in rls])
    assert "ada@example.test" not in blob and "+1000" not in blob


def test_s3_uses_get_only_and_limit_1(web):
    ctx, _ = web
    db = [x for x in ctx.client.log if "supabase.co" in x]
    assert db and all(x.startswith("GET ") for x in db)
    assert all("limit=1" in x for x in db if "/rest/v1/" in x and not x.endswith("/rest/v1/"))


def test_s3_empty_200_is_not_a_finding_and_unknown_tables_are_probed_from_bundle_hints(web):
    _, fs = web
    assert "public.payments" not in {f.asset.ref for f in fs}


def test_s3_skips_without_anon_key_and_refuses_foreign_hosts():
    ctx = dry_run_context()
    assert run(_all(ctx, [RlsSensor()])) == [] and "skipped" in ctx.notes[0]
    ctx2 = dry_run_context()
    ctx2.shared |= {"supabase_url": "https://victim.example.org", "anon_key": "x"}
    assert run(_all(ctx2, [RlsSensor()])) == [] and "not allowed" in ctx2.errors[0]["error"]
    assert project_allowed("https://abc.supabase.co", BASE_URL)
    assert project_allowed("https://demo.example", BASE_URL)
    assert not project_allowed("https://abc.supabase.co.evil.example", BASE_URL)
    assert not project_allowed("https://169.254.169.254", BASE_URL)


def test_tables_from_root_filters_rpc_and_junk():
    body = json.dumps({"paths": {"/": {}, "/a": {}, "/rpc/f": {}, "/b c": {}},
                       "definitions": {"a": {}, "x;drop": {}}})
    assert set(tables_from_root(body)) == {"a"}
    assert tables_from_root("not json") == []


def test_jwt_role_decoding():
    assert decode_jwt_role(demo.make_jwt("service_role")) == "service_role"
    assert decode_jwt_role("eyJx.eyJy.z") is None


def test_one_sensor_crash_does_not_abort_audit():
    class Boom:
        id, name = "SX", "boom"

        async def run(self, ctx):
            raise ValueError("kaboom")
    ctx = dry_run_context()
    fs = run(_all(ctx, [Boom(), HeadersSensor()]))
    assert any(f.rule_id == "HDR-001" for f in fs)
    assert ctx.errors[0]["sensor"] == "SX" and "kaboom" in ctx.errors[0]["error"]


def test_unverified_target_means_zero_requests_from_every_sensor():
    seen = []
    c = GuardedClient(verified=False, resolver=demo.resolver,
                      transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)))
    ctx = SensorContext(BASE_URL, c)
    run(_all(ctx, [HeadersSensor(), BundleSensor(), RlsSensor()]))
    assert seen == [] and len(ctx.errors) >= 2


def test_request_budget_shared_across_sensors():
    c = dry_run_client()
    c.budget = 5
    ctx = SensorContext(BASE_URL, c)
    run(_all(ctx, [HeadersSensor(), BundleSensor(), RlsSensor()]))
    assert c.used == 5 and any("budget" in e["error"] for e in ctx.errors)


def test_whole_dry_run_stays_inside_300_requests(web):
    ctx, _ = web
    assert ctx.client.used < 30
