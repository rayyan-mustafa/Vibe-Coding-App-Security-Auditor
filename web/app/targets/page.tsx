"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Target } from "@/lib/types";

export default function TargetsPage() {
  const router = useRouter();
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [baseUrl, setBaseUrl] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    try {
      const list = await api.listTargets();
      setTargets(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load targets");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function onAddTarget(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createTarget(baseUrl.trim(), repoUrl.trim() || null);
      setBaseUrl("");
      setRepoUrl("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add target");
    }
  }

  async function onVerify(id: string) {
    setError(null);
    setBusyId(id);
    try {
      await api.verifyTarget(id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed");
    } finally {
      setBusyId(null);
    }
  }

  async function onRunAudit(id: string) {
    setError(null);
    setBusyId(id);
    try {
      const audit = await api.createAudit(id);
      router.push(`/audits/${audit.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start audit");
      setBusyId(null);
    }
  }

  return (
    <main className="max-w-3xl mx-auto px-4 py-10 space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">Targets</h1>
          <p className="text-sm text-slate-600">
            Verify domain ownership via DNS TXT or a .well-known file before scanning.
          </p>
        </div>
        <Link href="/" className="text-sm text-slate-600 hover:text-slate-900 underline">
          New scan
        </Link>
      </div>

      <form onSubmit={onAddTarget} className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col sm:flex-row gap-3">
        <input
          type="url"
          required
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
          placeholder="https://app.example.com"
          className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm"
        />
        <input
          type="url"
          value={repoUrl}
          onChange={(e) => setRepoUrl(e.target.value)}
          placeholder="https://github.com/owner/repo (optional)"
          className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm"
        />
        <button
          type="submit"
          className="rounded-lg bg-slate-900 text-white text-sm font-medium px-4 py-2 hover:bg-slate-800 whitespace-nowrap"
        >
          Add target
        </button>
      </form>

      {error && (
        <div className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-2.5">
          {error}
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-500">Loading targets...</p>
      ) : targets.length === 0 ? (
        <p className="text-sm text-slate-500">No targets registered yet.</p>
      ) : (
        <div className="space-y-4">
          {targets.map((t) => (
            <div key={t.id} className="bg-white border border-slate-200 rounded-xl p-5 space-y-4 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-900">{t.base_url}</span>
                    <span
                      className={`text-xs font-medium px-2 py-0.5 rounded-full ${
                        t.verified
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {t.verified ? "Verified" : "Unverified"}
                    </span>
                  </div>
                  {t.repo_url && (
                    <p className="text-xs text-slate-500 mt-0.5">{t.repo_url}</p>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId === t.id}
                    onClick={() => onVerify(t.id)}
                    className="rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium px-3 py-1.5 hover:bg-slate-50 disabled:opacity-50"
                  >
                    {t.verified ? "Re-verify" : "Verify"}
                  </button>
                  <button
                    type="button"
                    disabled={!t.verified || busyId === t.id}
                    onClick={() => onRunAudit(t.id)}
                    className="rounded-lg bg-slate-900 text-white text-xs font-medium px-3 py-1.5 hover:bg-slate-800 disabled:opacity-40"
                  >
                    Run audit
                  </button>
                </div>
              </div>

              <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 text-xs text-slate-700 space-y-2">
                <div>
                  <span className="font-semibold text-slate-900">Option 1 — DNS TXT record:</span>{" "}
                  Add a TXT record on <code className="bg-white px-1 py-0.5 rounded border">{t.verification.dns_txt.name}</code> with value{" "}
                  <code className="bg-white px-1 py-0.5 rounded border select-all">{t.verification.dns_txt.value}</code>
                </div>
                <div>
                  <span className="font-semibold text-slate-900">Option 2 — .well-known file:</span>{" "}
                  Serve <code className="bg-white px-1 py-0.5 rounded border select-all">{t.verification.well_known}</code> returning{" "}
                  <code className="bg-white px-1 py-0.5 rounded border select-all">{t.verify_token}</code>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </main>
  );
}
