"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";
import { api } from "@/lib/api";

export default function HomePage() {
  const router = useRouter();
  const [baseUrl, setBaseUrl] = useState("https://demo.example");
  const [repoUrl, setRepoUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const target = await api.createTarget(baseUrl.trim(), repoUrl.trim() || null);
      try {
        await api.verifyTarget(target.id);
        const audit = await api.createAudit(target.id);
        router.push(`/audits/${audit.id}`);
      } catch {
        router.push(`/targets?highlight=${encodeURIComponent(target.id)}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start scan");
      setBusy(false);
    }
  }

  return (
    <main className="min-h-screen flex flex-col justify-between px-4 py-12 max-w-xl mx-auto">
      <div className="my-auto space-y-6">
        <div className="space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Launch-Readiness Auditor
          </h1>
          <p className="text-slate-600 text-base">
            Other tools hand you 100 findings. This one hands you the fix cards that close the
            route leaking your data in 4 hours.
          </p>
        </div>

        <form onSubmit={onSubmit} className="bg-white border border-slate-200 rounded-xl p-5 space-y-4 shadow-sm">
          <div>
            <label htmlFor="base_url" className="block text-sm font-medium text-slate-700 mb-1">
              App URL
            </label>
            <input
              id="base_url"
              type="url"
              required
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="https://your-app.vercel.app"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-slate-900"
            />
          </div>

          <div>
            <label htmlFor="repo_url" className="block text-sm font-medium text-slate-700 mb-1">
              GitHub Repo URL <span className="text-slate-400 font-normal">(optional)</span>
            </label>
            <input
              id="repo_url"
              type="url"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repo"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-slate-900"
            />
          </div>

          {error && (
            <p className="text-sm text-red-600 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-lg bg-slate-900 text-white text-sm font-medium py-2.5 px-4 hover:bg-slate-800 disabled:opacity-50"
          >
            {busy ? "Starting scan..." : "Run scan"}
          </button>
        </form>

        <div className="text-center">
          <Link href="/targets" className="text-sm text-slate-500 hover:text-slate-800 underline">
            Manage verified targets
          </Link>
        </div>
      </div>
    </main>
  );
}
