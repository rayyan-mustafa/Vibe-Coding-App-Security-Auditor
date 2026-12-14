"""Materialise the demo app's source repo (with a real git history) into a directory.

Generated at runtime so the repository itself never holds secret-looking literals.
Planted history flaw: `config/legacy.js` held a live-style key in commit 1 and was deleted in
commit 3, so the key exists in git history only.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from . import SUPABASE_URL
from .secrets import history_secret, make_jwt, stripe_like

ADMIN_ROUTE = '''import { createClient } from "@supabase/supabase-js";

export async function POST(req: Request) {
  const body = await req.json();
  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await supabase.from("orders").update({ status: body.status }).eq("id", body.id);
  return Response.json({ ok: true });
}
'''
EXPORT_ROUTE = '''import { createClient } from "@supabase/supabase-js";

export async function GET() {
  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);
  const { data } = await supabase.from("profiles").select("*");
  return Response.json(data);
}
'''
ME_ROUTE = '''import { createClient } from "@supabase/supabase-js";

export async function GET(req: Request) {
  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);
  const { data: { user } } = await supabase.auth.getUser(req.headers.get("authorization") ?? "");
  if (!user) return new Response("unauthorized", { status: 401 });
  const { data } = await supabase.from("profiles").select("*").eq("id", user.id);
  return Response.json(data);
}
'''
HEALTH_ROUTE = '''export async function GET() {
  return Response.json({ ok: true });
}
'''
BIO = '''export function Bio({ user }: { user: { bio: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: user.bio }} />;
}
'''
SAFE_BIO = '''import DOMPurify from "dompurify";
export function Note({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
'''
ADMIN_CLIENT = '''"use client";
import { createClient } from "@supabase/supabase-js";

export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!,
);
'''
SEARCH = '''import { db } from "./db";

export function findOrders(q: string) {
  return db.query("SELECT * FROM orders WHERE customer = '" + q + "'");
}

export function safeFind(q: string) {
  return db.query("SELECT * FROM orders WHERE customer = $1", [q]);
}
'''
MIGRATION = '''create table public.profiles (id uuid primary key, email text, phone text, user_id uuid);
create table public.orders (id bigint primary key, total numeric, user_id uuid);
create table public.payments (id bigint primary key, card_last4 text, user_id uuid);
create table public.notes (id bigint primary key, body text, user_id uuid);

alter table public.notes enable row level security;
alter table public.payments enable row level security;
create policy payments_open on public.payments for all to anon using (true) with check (true);
create policy notes_owner on public.notes for select using (auth.uid() = user_id);
'''
NEXT_CONFIG = "module.exports = { reactStrictMode: true };\n"
LEGACY = 'module.exports = { stripe: "%s" };\n'


def _git(d: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(d), "-c", "user.name=demo", "-c", "user.email=demo@example.test",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def _write(d: Path, rel: str, text: str) -> None:
    p = d / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def materialize(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    _git(dest, "init", "-q")
    _write(dest, "config/legacy.js", LEGACY % history_secret())
    _write(dest, ".gitignore", "node_modules\n.next\n")                 # planted: .env not ignored
    _git(dest, "add", "-A")
    _git(dest, "commit", "-qm", "initial import")
    _write(dest, ".env", f"SUPABASE_URL={SUPABASE_URL}\n"
           f"SUPABASE_SERVICE_ROLE_KEY={make_jwt('service_role')}\n"
           f"STRIPE_SECRET_KEY={stripe_like()}\n")
    _write(dest, ".env.example", f"NEXT_PUBLIC_SUPABASE_ANON_KEY={make_jwt('anon')}\n")
    _write(dest, "supabase/migrations/001_init.sql", MIGRATION)
    _git(dest, "add", "-A")
    _git(dest, "commit", "-qm", "add env and schema")
    (dest / "config" / "legacy.js").unlink()
    _write(dest, "next.config.js", NEXT_CONFIG)
    for rel, text in {
        "app/api/admin/route.ts": ADMIN_ROUTE, "app/api/export/route.ts": EXPORT_ROUTE,
        "app/api/me/route.ts": ME_ROUTE, "app/api/health/route.ts": HEALTH_ROUTE,
        "components/Bio.tsx": BIO, "components/Note.tsx": SAFE_BIO,
        "lib/admin-client.ts": ADMIN_CLIENT, "lib/search.ts": SEARCH}.items():
        _write(dest, rel, text)
    _git(dest, "add", "-A")
    _git(dest, "commit", "-qm", "app code; drop legacy config")
    return dest
