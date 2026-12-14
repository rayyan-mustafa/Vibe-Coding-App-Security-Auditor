"""The virtual deployed app: demo.example (Next.js) and demoproj123.supabase.co (PostgREST).

`transport()` returns an `httpx.MockTransport`; the handler routes on the Host header because
the guarded client connects to the pinned IP. No real network is ever used.
"""
from __future__ import annotations

import httpx

from . import BASE_URL, SUPABASE_URL
from .secrets import make_jwt, stripe_like

PUBLIC_IP = "93.184.216.34"
APP_HOST = "demo.example"
DB_HOST = "demoproj123.supabase.co"
BUNDLE_PATH = "/_next/static/chunks/main-7f3a.js"

# Table rows that exist behind PostgREST. The sensors must only ever keep the column names.
ROWS: dict[str, list[dict]] = {
    "profiles": [{"id": "u-1", "email": "ada@example.test", "phone": "+10000000000"}],
    "orders": [{"id": 1, "total": 42, "status": "paid"}],
    "payments": [],       # RLS hides everything from anon: empty 200 proves nothing
}


def resolver(host: str) -> list[str]:
    if host in (APP_HOST, DB_HOST):
        return [PUBLIC_IP]
    raise OSError(f"NXDOMAIN {host}")


def bundle_js() -> str:
    return "\n".join([
        '"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[179],{',
        f'  env:{{NEXT_PUBLIC_SUPABASE_URL:"{SUPABASE_URL}",',
        f'  NEXT_PUBLIC_SUPABASE_ANON_KEY:"{make_jwt("anon")}",',
        f'  SUPABASE_SERVICE_ROLE_KEY:"{make_jwt("service_role")}",',
        f'  STRIPE_SECRET_KEY:"{stripe_like()}"}},',
        '  traceId:"3f2b8c1e-9d4a-4b7e-8a61-0c5d2e9f1a77",',                   # UUID (not secret)
        '  integrity:"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",',   # SRI hash
        '  build:"9c1e5f0a8b7d6c4e3a2b1f0e9d8c7b6a5f4e3d2c",',                  # commit hash
        ('  load:async()=>{const s=createClient(env.NEXT_PUBLIC_SUPABASE_URL,'
         'env.NEXT_PUBLIC_SUPABASE_ANON_KEY);'),
        '  await s.from("profiles").select("*");await s.from("orders").select("*");',
        '  await s.from("payments").select("*")}',
        "}]);",
    ])


def html() -> str:
    return ('<!doctype html><html><head><title>Demo SaaS</title>'
            f'<script src="{BUNDLE_PATH}" defer></script>'
            '<script src="https://cdn.other.example/analytics.js"></script></head>'
            '<body><h1>Demo SaaS</h1></body></html>')


def handler(req: httpx.Request) -> httpx.Response:
    host = req.headers.get("host", "").split(":")[0]
    path = req.url.path
    origin = req.headers.get("origin")
    if host == APP_HOST:
        cors = {}
        if origin:   # planted: reflects any Origin and allows credentials
            cors = {"access-control-allow-origin": origin,
                    "access-control-allow-credentials": "true"}
        if req.method == "OPTIONS":
            return httpx.Response(204, headers=cors)
        if path == BUNDLE_PATH:
            return httpx.Response(200, text=bundle_js(),
                                  headers={"content-type": "application/javascript", **cors})
        if path == "/":
            return httpx.Response(200, text=html(),
                                  headers={"content-type": "text/html", **cors})
        return httpx.Response(404, text="not found")
    if host == DB_HOST:
        key = req.headers.get("apikey", "")
        if not key:
            return httpx.Response(401, json={"message": "No API key found in request"})
        if path == "/rest/v1/":
            return httpx.Response(200, json={
                "swagger": "2.0",
                "paths": {"/": {}, "/profiles": {}, "/orders": {}, "/payments": {},
                          "/audit_logs": {}, "/rpc/do_thing": {}},
                "definitions": {"profiles": {}, "orders": {}, "payments": {}, "audit_logs": {}}})
        t = path.removeprefix("/rest/v1/")
        if t in ROWS:
            rows = ROWS[t][:1] if req.url.params.get("limit") == "1" else ROWS[t]
            return httpx.Response(200, json=rows)
        return httpx.Response(404, json={"message": "relation does not exist"})
    return httpx.Response(502, text=f"unknown host {host}")


def transport() -> httpx.MockTransport:
    return httpx.MockTransport(handler)


__all__ = ["BASE_URL", "bundle_js", "handler", "resolver", "transport"]
