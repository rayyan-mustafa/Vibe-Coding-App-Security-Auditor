"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Audit, FixCard, PlanResponse, ToolType, VerdictType } from "@/lib/types";

const VERDICT_STYLE: Record<VerdictType, string> = {
  BLOCK: "bg-red-100 text-red-800 border-red-200",
  WARN: "bg-amber-100 text-amber-800 border-amber-200",
  PASS: "bg-emerald-100 text-emerald-800 border-emerald-200",
};

const SEV_STYLE: Record<FixCard["severity"], string> = {
  critical: "bg-red-100 text-red-800",
  high: "bg-orange-100 text-orange-800",
  medium: "bg-amber-100 text-amber-800",
  low: "bg-slate-100 text-slate-700",
};

const TOOLS: { value: ToolType; label: string }[] = [
  { value: "cursor", label: "Cursor" },
  { value: "lovable", label: "Lovable" },
  { value: "antigravity", label: "Antigravity" },
  { value: "claude_code", label: "Claude Code" },
];

export default function AuditCardsPage() {
  const params = useParams<{ id: string }>();
  const auditId = params.id;

  const [hours, setHours] = useState<number>(4);
  const [audit, setAudit] = useState<Audit | null>(null);
  const [plan, setPlan] = useState<PlanResponse | null>(null);
  const [isFixtureMode, setIsFixtureMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedTools, setSelectedTools] = useState<Record<string, ToolType>>({});
  const [prompts, setPrompts] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [prNotice, setPrNotice] = useState<Record<string, string>>({});

  const loadData = useCallback(
    async (budgetHours: number) => {
      try {
        const [a, p, h] = await Promise.all([
          api.getAudit(auditId),
          api.getPlan(auditId, budgetHours, false),
          api.health(),
        ]);
        setAudit(a);
        setPlan(p);
        setIsFixtureMode(h.mode === "fixture");
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load audit");
      } finally {
        setLoading(false);
      }
    },
    [auditId]
  );

  useEffect(() => {
    void loadData(hours);
  }, [hours, loadData]);

  async function onCopyPrompt(fixKey: string) {
    setBusyKey(fixKey);
    setError(null);
    const tool = selectedTools[fixKey] || "cursor";
    try {
      const res = await api.createFix(auditId, fixKey, tool, false);
      setPrompts((prev) => ({ ...prev, [fixKey]: res.prompt }));
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(res.prompt);
      }
      setCopiedKey(fixKey);
      setTimeout(() => setCopiedKey((cur) => (cur === fixKey ? null : cur)), 2500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate fix prompt");
    } finally {
      setBusyKey(null);
    }
  }

  async function onOpenPr(fixKey: string) {
    setBusyKey(fixKey);
    const tool = selectedTools[fixKey] || "cursor";
    try {
      const res = await api.createFix(auditId, fixKey, tool, true);
      if (res.pr_url) {
        setPrNotice((prev) => ({ ...prev, [fixKey]: `PR opened: ${res.pr_url}` }));
      }
    } catch (err) {
      setPrNotice((prev) => ({
        ...prev,
        [fixKey]: err instanceof Error ? err.message : "PR creation unavailable",
      }));
    } finally {
      setBusyKey(null);
    }
  }

  async function onRetest(fixKey: string) {
    setBusyKey(fixKey);
    setError(null);
    try {
      await api.rescan(auditId, fixKey, isFixtureMode);
      await loadData(hours);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Retest failed");
    } finally {
      setBusyKey(null);
    }
  }

  if (loading) {
    return (
      <main className="max-w-3xl mx-auto px-4 py-12">
        <p className="text-sm text-slate-500">Loading fix plan...</p>
      </main>
    );
  }

  if (error && !audit) {
    return (
      <main className="max-w-3xl mx-auto px-4 py-12 space-y-4">
        <p className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-3">
          {error}
        </p>
        <Link href="/" className="text-sm text-slate-600 underline">
          Back to home
        </Link>
      </main>
    );
  }

  const verdict = audit?.verdict || "WARN";
  const cards = plan?.cards || [];
  const later = plan?.later || [];
  const verified = plan?.verified || [];

  return (
    <main className="max-w-3xl mx-auto px-4 py-8 space-y-6">
      {/* Compact Header Strip */}
      <header className="bg-white border border-slate-200 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4 shadow-sm">
        <div className="flex items-center gap-3">
          <span
            className={`text-xs font-bold px-2.5 py-1 rounded-full border ${VERDICT_STYLE[verdict]}`}
          >
            {verdict}
          </span>
          <div>
            <div className="text-sm font-semibold text-slate-900">
              Readiness score: {audit?.readiness_score ?? "--"}/100
            </div>
            <div className="text-xs text-slate-500">
              {audit?.counts.open ?? 0} open issues · {audit?.counts.fixed ?? 0} fixed
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label htmlFor="hours-select" className="text-xs text-slate-600">
            Budget:
          </label>
          <select
            id="hours-select"
            value={hours}
            onChange={(e) => setHours(Number(e.target.value))}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800"
          >
            {Array.from({ length: 16 }, (_, i) => i + 1).map((h) => (
              <option key={h} value={h}>
                {h} {h === 1 ? "hour" : "hours"}
              </option>
            ))}
          </select>

        </div>
      </header>

      {error && (
        <div className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-2.5">
          {error}
        </div>
      )}

      {/* Flat Vertical Stack of 3-Section Fix Cards */}
      {cards.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-xl p-6 text-center space-y-2">
          <p className="text-sm font-medium text-slate-900">
            No open fixes in your {hours}-hour budget.
          </p>
          <p className="text-xs text-slate-500">
            {later.length > 0
              ? "Increase your hours budget above or expand the remaining items below."
              : "All detected issues are verified fixed."}
          </p>
        </div>
      ) : (
        <section className="space-y-4">
          {cards.map((card, idx) => {
            const rank = card.rank ?? idx + 1;
            const tool = selectedTools[card.fix_key] || "cursor";
            const isVerified = card.state === "Verified fixed";
            const busy = busyKey === card.fix_key;

            return (
              <article
                key={card.fix_key}
                className="bg-white border border-slate-200 rounded-xl p-5 space-y-4 shadow-sm"
              >
                {/* Card Title Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-slate-500">Fix #{rank}</span>
                    <h2 className="text-base font-semibold text-slate-900">{card.title}</h2>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-slate-600 bg-slate-100 px-2 py-0.5 rounded-full">
                      {card.minutes}
                    </span>
                    <span
                      className={`text-xs font-medium px-2 py-0.5 rounded-full capitalize ${SEV_STYLE[card.severity]}`}
                    >
                      {card.severity}
                    </span>
                  </div>
                </div>

                {/* Section 1: The issue */}
                <div className="space-y-1">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    The issue
                  </h3>
                  <p className="text-sm text-slate-700 leading-relaxed">{card.issue}</p>
                </div>

                {/* Section 2: Your next step */}
                <div className="space-y-2 pt-1 border-t border-slate-100">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Your next step
                  </h3>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label={`AI tool for ${card.title}`}
                      value={tool}
                      onChange={(e) =>
                        setSelectedTools((prev) => ({
                          ...prev,
                          [card.fix_key]: e.target.value as ToolType,
                        }))
                      }
                      className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                    >
                      {TOOLS.map((t) => (
                        <option key={t.value} value={t.value}>
                          {t.label}
                        </option>
                      ))}
                    </select>

                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onCopyPrompt(card.fix_key)}
                      className="rounded-lg bg-slate-900 text-white text-xs font-medium px-3 py-1.5 hover:bg-slate-800 disabled:opacity-50"
                    >
                      {copiedKey === card.fix_key ? "Copied!" : "Copy fix prompt"}
                    </button>

                    {card.has_pr && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => onOpenPr(card.fix_key)}
                        className="rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium px-3 py-1.5 hover:bg-slate-50 disabled:opacity-50"
                      >
                        Open PR
                      </button>
                    )}
                  </div>

                  {prNotice[card.fix_key] && (
                    <p className="text-xs text-amber-700">{prNotice[card.fix_key]}</p>
                  )}

                  {prompts[card.fix_key] && (
                    <pre className="text-xs bg-slate-50 border border-slate-200 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap text-slate-700">
                      {prompts[card.fix_key]}
                    </pre>
                  )}
                </div>

                {/* Section 3: Retest the fix */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                      Retest the fix
                    </span>
                    <span
                      className={`text-xs font-medium px-2 py-0.5 rounded-full ${
                        isVerified
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-slate-100 text-slate-700"
                      }`}
                    >
                      {card.state}
                    </span>
                  </div>

                  <button
                    type="button"
                    disabled={busy || isVerified}
                    onClick={() => onRetest(card.fix_key)}
                    className="rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium px-3 py-1.5 hover:bg-slate-50 disabled:opacity-40"
                  >
                    {busy ? "Retesting..." : "Retest now"}
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      )}

      {/* Collapsed Later Items Outside Budget */}
      {later.length > 0 && (
        <details className="bg-white border border-slate-200 rounded-xl p-4">
          <summary className="cursor-pointer text-sm font-medium text-slate-700">
            Later items outside your {hours}-hour budget ({later.length})
          </summary>
          <ul className="mt-3 space-y-2 border-t border-slate-100 pt-3">
            {later.map((item) => (
              <li
                key={item.fix_key}
                className="flex items-center justify-between gap-2 text-xs text-slate-600"
              >
                <span>
                  <span className="font-medium text-slate-800">{item.title}</span> — {item.asset}
                </span>
                <span className="text-slate-500 whitespace-nowrap">
                  {item.minutes} · {item.severity}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}

      {/* Collapsed Verified Items */}
      {verified.length > 0 && (
        <details className="bg-white border border-slate-200 rounded-xl p-4">
          <summary className="cursor-pointer text-sm font-medium text-emerald-800">
            Verified fixed ({verified.length})
          </summary>
          <ul className="mt-3 space-y-1.5 border-t border-slate-100 pt-3">
            {verified.map((v) => (
              <li key={v.fix_key} className="text-xs text-slate-700 flex items-center justify-between">
                <span>{v.fix_key}</span>
                <span className="bg-emerald-100 text-emerald-800 px-2 py-0.5 rounded-full font-medium">
                  {v.state}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}

      {/* Single Quiet Footer Link to Inspector */}
      <footer className="pt-6 pb-4 text-center">
        <Link
          href={`/audits/${auditId}/inspector`}
          className="text-xs text-slate-400 hover:text-slate-600 underline"
        >
          Technical &amp; lab view
        </Link>
      </footer>
    </main>
  );
}
