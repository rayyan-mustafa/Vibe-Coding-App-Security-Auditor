# >>> PROGRESS TRACKER (agents: read this first, update ticks as you work) <<<

## !!! MANDATORY CHECKPOINT RULE (every agent, every session) !!!
This file is the single source of truth for hand-offs between agents. Follow this loop for EVERY item:
1. Work on the first unticked item under "NEXT UP" (in order; one item per checkpoint, never batch several).
2. When the item is done (code + tests green), edit THIS tracker in the same step: tick `[x]` the item, add a one-line description of what was built (module names, test targets, numbers), put any gotchas under "Known notes", refresh the test count, and update **Last updated** and **Repo state**.
3. Immediately run `scripts/checkpoint.sh "short message"`. It runs ruff + pytest, commits, and exports the repo tarball and this spec to `/mnt/user-data/outputs`. Do this BEFORE starting the next item, so the exported archive and spec are always current even if the session dies.
4. Never end a turn with finished-but-unticked work, uncommitted changes, or a stale archive. If something is half done, leave it unticked and write what is left in "Known notes".
5. At the end of a session, call `present_files` on `/mnt/user-data/outputs/auditor-repo.tar.gz` and `/mnt/user-data/outputs/launch_readiness_auditor_build_spec_v3.md` so the user can download the latest copies.
Setup notes: the tarball unpacks to a top-level `repo/` folder (project root is `<extract dir>/repo`). The tarball excludes `.git`; if there is no `.git`, run `git init` and make a baseline commit before the first checkpoint. Install with `pip install -e ".[dev]" --break-system-packages`. Keep `make test`, `ruff`, and `mypy engine` green; register new subpackages in `pyproject.toml` `packages`.


**Last updated:** 14 Dec 2026 by Gemini (session 5, checkpoint: Continuous COMPLETE = `README.md` with Mermaid architecture + cost/limits, `docker-compose.yml` + Dockerfiles, full-stack `.github/workflows/ci.yml`, `Makefile` `stack`/`web` targets; remaining: M5 stretch sensors/PDF/benchmark). Checkpoint routine: `scripts/checkpoint.sh "msg"` (lint + tests + commit + export tar/spec to outputs). **Repo state:** M0 COMPLETE; M1 done; M2 3/3 done; M3 done; M4 done; Continuous done (842 Python tests + Next.js `tsc` & `next build` green).
**How to continue:** `pip install -e ".[dev]"`, then `make test` (842 tests green at last checkpoint) and `make demo`.
Pick the first unticked item under "NEXT UP". Tick boxes here, commit, keep `make test` green.
Rule: lab algorithms in `engine/` use numpy only; `networkx`/`sklearn` only in `tests/`.

## Done so far
- [x] Repo scaffold: `pyproject.toml`, `Makefile` (`test`, `lint`, `demo`), `.gitignore`, CI (`.github/workflows/ci.yml`: ruff + pytest)
- [x] `engine/graph.py`: Node/Edge (frozen), `Graph`, `with_patched`, `hops_to_crown`, heuristic h(n)=min_effort*hops (admissible+consistent)
- [x] Lab 4 BFS (goal test on generation) in `engine/search.py`
- [x] Lab 5 DFS: `dfs_first`, `dfs_all_paths` (max_depth=8, max_paths=500, risk-sorted), `find_cycles` (white/grey/black)
- [x] Lab 6 Greedy, A*, Dijkstra; tests: A* cost == Dijkstra == networkx on 200 random graphs; BFS min-hops vs networkx
- [x] Lab 7 `engine/adversarial.py`: minimax + alpha-beta (State = applied, exploited, hours_left, ply; depth 6; branch cap 8), `plan_fixes`, `greedy_ratio_plan`; tests: alpha-beta == minimax on 100 random games, budget respected
- [x] Lab 11 `engine/chaining.py`: forward chaining with `derived_by`, backward chaining `prove(depth=12)` with proof trees grounded in finding IDs, all 34 rules R01-R34, `verdict()` BLOCK/WARN/PASS (closed world); fixtures for 15 of 34 rules
- [x] Demo scenario `engine/scenario.py` (3 crown-jewel tables, anon key, service_role leak, unauth admin route, LLM endpoint, 6 fixes) and `python -m engine.demo` (prints paths, 4h plan vs greedy, verdict + proof tree)
- [x] Unit tests: `tests/test_search.py`, `test_adversarial.py`, `test_chaining.py` (365 passing, ruff clean)

## Known notes / gotchas
- **M4 (session 5):** (1) `engine/catalog.py` & `rules/catalog.yaml` now map `XSS-001 -> F-XSS-01`, `SQLI-001 -> F-SQLI-01`, `AWS-003 -> F-AWS-03`; `api/narrative.py` has tailored prompts for all 28 rules and embeds deterministic RLS SQL when a table has a single owner column. (2) `api/fixes.py` implements `F-RLS-01` (exact single owner uuid column gate), `F-HDR-01` (`next.config.mjs` / `module.exports` `next.config.js` + `lib/security-headers.mjs`), `F-SEC-01` (`.gitignore` + `ROTATION_CHECKLIST.md`), and `open_github_pr` via GitHub REST API (`GITHUB_TOKEN`). (3) `api/pipeline.py` `rescan()` + `sensors/source.py` now re-run only affected sensors (`only_sensors`, including `S2` when `S3` is affected).
- **M3 (session 5):** (1) `supabase/migrations/0001_initial_schema.sql` defines all 9 section-4 tables with RLS enabled and `owner_id = auth.uid()` policies; `api/` still uses the in-memory store until Supabase DB persistence/client wiring is connected. (2) `api/app.py` now includes `CORSMiddleware` (`CORS_ORIGINS` env var, defaulting to `http://localhost:3000,http://127.0.0.1:3000`). (3) `web/` is a Next.js 14 App Router + TypeScript + Tailwind app: `@xyflow/react` and `recharts` are imported ONLY in `/audits/[id]/inspector` (`101 kB` first-load JS on `/audits/[id]` vs `253 kB` on `/inspector`).
- **M2c (session 4):** (1) Semgrep OSS is NOT wired in: S4 implements the spec's custom rules directly with regexes (heuristic, confidence 0.7-0.85, `confirmed=False`). Gitleaks is an optional extra detector. (2) Repo clone depth is 50, not the spec's `--depth 1`, because SEC-002 needs history; flagged for the report. (3) `repo_public` is always False for now (no way to know): SEC-* secrets only create an internet path in the graph if the same secret also leaks via the bundle (same `ref`, so the graph merges them). Add a repo-visibility check (GitHub API) in M4. (4) `/rescan` re-runs ALL sensors, not only the affected one (spec section 7 wants affected-only): optimise in M4. (5) A rescan does not re-check the 30-day verification window. (6) S2 only follows same-origin scripts; S3 only probes `*.supabase.co|in` or the verified host. (7) JWT signatures are never validated (we cannot, and must not use a service key): BUN-001 means 'a service_role-claim JWT is public', recorded as `signature_verified=False`. (8) S6-S10 (rate limit, deps, LLM, AWS, importers) are not implemented; S6/S7 are SHOULD tier, do them with M4/M5. (9) `FixtureSource` is still the default; `SENSORS=dry_run uvicorn api.main:app` serves the sensor-backed demo. (10) Demo credentials are generated at runtime in `demo_target/secrets.py`; a test asserts no secret-looking literal sits in `demo_target/*.py` (CI dogfooding).
- **M2a (session 4):** (1) DNS-rebinding is closed by pinning: the client connects to the validated IP and passes the hostname as SNI/Host, so tests that use `httpx.MockTransport` must route on `request.headers['host']`, not `request.url.host`. (2) `verify_ownership` is sync (uses `asyncio.run`), fine for FastAPI sync endpoints. (3) Parent-domain TXT lookup has no public-suffix list; documented in `sensors/verify.py`. (4) Allowed ports are 80/443/8080/8443/3000 only. (5) `create_app(url_check=...)` is NOT wired by default (fixture mode); `api/main.py` wiring for live mode lands with M2c (`SENSORS=live`). (6) pyproject now depends on `httpx` + `dnspython` and packages include `sensors`; `ruff`/`mypy` cover `sensors`. (7) S3 design decision (read-only guarantee): the RLS probe only issues GET, so it can emit RLS-001 (anon read) but can NOT observe RLS-002/RLS-003 (RLS disabled / anon write) without mutating; those come from S4 static analysis of migrations/handlers. Do not add write probes.
- Alpha-beta planner uses a receding horizon: each round ranks fixes with immediate risk reduction by their alpha-beta value (pure root-minimax picked useless/pass moves because of horizon pessimism). If no single fix helps (plateau: parallel paths to one asset) `_plateau_escape` looks for a 2-3 fix combo within budget. On the main demo, alpha-beta, greedy and GA all tie (checked vs brute force at 1-6h). `plateau_scenario()` in `engine/scenario.py` is the case where alpha-beta/GA reach risk 0.0 and greedy stalls at 0.9: use it for the inspector comparison. Limitation: the planner's risk objective is max over crown jewels (worst single path).
- **models.py contract (for M1 follow-ups):** `RawFinding` has NO severity/feature fields (sensors observe only; `extra=forbid` enforces it). Evidence never holds row contents or full secrets: `Evidence.from_secret()` stores first 4 chars + SHA-256; `details` rejects keys like rows/value/secret/token and strings >200 chars. Sensors signal facts via `Evidence.confirmed` (directly observed -> `evidence_confirmed=1`), `RawFinding.requires_auth`, `Evidence.columns` (drives `data_sensitivity` by keyword tiers) and `Evidence.details['jwt_role']` (service_role=1.0, anon=0.4). `state` is `open | verified_fixed`. `aws_*` assets map onto the ML `db_table`/`route` kinds as a documented approximation (models were not trained on AWS rows). The catalog loader (next item) must return `dict[str, RuleInfo]` and pass it to `normalize(..., catalog=)`; `RuleInfo` fields: cwe, asvs (format `V4.1.1`), default_severity 1..4, exploit_complexity 1..5. `has_template_fix` is NOT stored on `Finding`; compute it from the fix catalog when calling `ml_row`.
- **Catalog verification status (13 Dec 2026):** all 14 ASVS ids were checked against the OFFICIAL ASVS 4.0.3 CSV (OWASP/ASVS tag v4.0.3) and vendored in `rules/asvs_4.0.3_subset.json`; `tests/test_catalog.py` re-verifies offline and fails on stale/missing ids. CWE-1427, 1395, 942, 732 were confirmed on cwe.mitre.org (`verified: mitre-web`); CWE-79/89/116/307/523/770/798/1021 appear in the ASVS CWE mapping (`asvs-csv`); **CWE-862, 306, 200, 284, 693, 269 are `verified: knowledge` = NOT re-fetched: re-verify before publishing** (spec section 6 requires every ASVS/CWE reference to be verified). ASVS 4.0.3 has no LLM, cloud/IAM or Supabase requirements, so those rules use `asvs: null` + notes (do not invent mappings). Where the finding's CWE differs from ASVS's own CWE for that requirement (e.g. V4.1.1 -> CWE-602 but spec example uses CWE-862) the rule's `notes` must name the ASVS CWE (a test enforces it). To change ASVS refs: edit the catalog, then `python scripts/vendor_asvs.py <csv-or-url>` to regenerate the subset.
- **Catalog gaps for later items:** XSS-001, SQLI-001 and AWS-003 have no fix id (spec section 7 has none): add fixes in M4 and extend `KNOWN_FIX_IDS`. SQLI-001 has no expert-system rule (R01-R34), so it never changes the verdict. The graph-builder item must define rule_id -> graph nodes/edges/chaining facts (e.g. RATE-001 + `details['route_kind']=='login'` -> `login_route`; AUTH-002 + `details['table']` -> `route_writes`; BUN-001/SEC-001 + `details['jwt_role']` -> `secret_role`). `ruff` scope is `engine tests` only (scripts/ has pre-existing nits, intentionally untouched).
- **Graph-builder contract (for API/sensors):** sensors pass facts via `Evidence.details`: `jwt_role` (BUN/CODE/SEC), `table` (AUTH-002, LLM-002/003), `tool_access='write'` (LLM-002), `route_kind='login'` (RATE-*), `repo_public=True` (SEC-*, else a repo secret is a fact/verdict but has no internet path), `db_ref` (AWS-002). Site-wide facts (headers, XSS sink) use the `site` argument (base URL) as subject. Modelling choices to disclose: (1) a `repo` node type was added (spec edges mention `leaks` from repo; node table lacks it); (2) a service_role secret adds a `db:*` all-tables crown jewel plus reads edges to every known table; (3) if RLS findings exist but no anon-key finding, a direct `internet->role:anon` grants edge (effort 2, likelihood 0.9, no fix) stands in for the key (S3 itself proved the key is obtainable); (4) every `db_table` node is a crown jewel with impact = `data_sensitivity`; (5) edge effort = rule `exploit_complexity`, likelihood = finding confidence; structural edges are effort 1 / likelihood 1. AWS-003 adds an `aws_iam_role` node but no edge (no honest internet->role path without more evidence). `mypy engine` needs `--python-version 3.13` in the Python 3.13 sandbox (config pins 3.11; numpy stubs fail otherwise).
- **API notes (session 3):** (1) Added beyond the spec's list: `GET /targets` and `?compare=` on `/plan`; `/plan` also carries the cards so the UI needs one call. (2) Ownership verification is a stub (`fixture_verifier` always passes): M2 must inject the real DNS/.well-known check via `create_app(verifier=)`, plus the SSRF guard on `base_url`. (3) `POST /rescan {simulate_fix: true}` exists ONLY in fixture mode (400 otherwise); it lets the demo flip a card without real sensors. (4) `POST /audits/{id}/fixes {open_pr: true}` returns 501 (M4) or 422 when the rule has no template; prompts are generic per fix id: M4 must add per-rule prompts with file/line detail and the RLS owner-column SQL. (5) `POST /audits/{id}/fuzz` is a 501 stub (M5). (6) `POST /ml/train` is on by default in fixture mode but OFF when `AUTH_MODE=jwt` unless `ML_TRAIN_ENABLED=true` (any user could otherwise overwrite shared models); it needs an admin role before deploy. (7) A fix that closes several findings costs `fix_cost` = largest hours estimate + 25% of the others (`engine/graph_builder.py`), not the sum. (8) Readiness score = 100 - 20/blocker - 5/warning, capped 59 on BLOCK and 89 on WARN. (9) `/ml/models` and the store are global/in-memory; persistence arrives with the M3 Supabase schema. (10) `make lint`/CI now cover `api`; `mypy` needs `--python-version 3.13` in this sandbox.
- GitHub push was NOT done from this session (no credentials). Work lives in the folder; push from a machine with access.

## NEXT UP (in order)
### M0 leftovers
- [x] `engine/kmeans.py` (Lab 10): k-means++ init, n_init=10, max_iter=100, `choose_k` 2..6, hand-written silhouette; tests vs sklearn (silhouette exact, inertia on separated blobs). Note: elbow can't detect an elbow at k=2 (range boundary); silhouette picks `best_k`.
- [x] `engine/ga.py` (Lab 9b): generic GA core (tournament k=3, elitism 2, crossover p=0.8, seeded) + `plan_ga` fix-plan baseline (pop 40, 60 gens); matches brute-force optimum at every budget on demo
- [x] Lab 9a prompt-injection GA fuzzer (`engine/fuzzer.py`, `fuzz/fragments.yaml` 42 fragments / 7 categories, `POST /audits/{id}/fuzz`, `tests/test_fuzzer.py` 4 tests): reuses `genetic_algorithm`, pop 20, 10 gens, elitism 2, replace p=0.15, insert/delete p=0.05, hard stop 200 calls @ 500 ms
- [x] `engine/ml/common.py` (csv, 80/20 split seed 42, train-only Standardizer, `save_model`/`load_model` -> `models/{name}/{version}/weights.npz + meta.json`)
- [x] `engine/ml/linreg.py` (Lab 12): normal equation + GD (lr 0.05, 2000 it) + ridge; matches sklearn to 1e-6; `scripts/gen_hours.py` -> `data/hours.csv` (600 synthetic rows); trained `models/linreg/v1` (test R^2 ~0.9, target >= 0.70). `predict_hours(rows)` is what the card time badge should call.
- [x] `engine/ml/tree.py` (Lab 13): CART (Gini, max_depth=5, min_samples_leaf=3, zero-gain splits allowed like sklearn), `export_rules()` IF/THEN, array (de)serialisation; trained `models/tree/v1` test acc 0.8875 (target >= 0.80), identical to sklearn on the same split. `scripts/gen_severity.py` -> `data/severity.csv` (400 rows). **HONESTY TODO:** the 100 rows with `source=placeholder_handlabel` are synthetic stand-ins; a human must hand-label 100 real OWASP Juice Shop findings and replace them before the report calls them 'hand-labelled'. Severity labels are synthetic IF/THEN rules + 3% (generated) / 10% (placeholder) label noise; disclose in report.
- [x] `engine/ml/perceptron.py` (Lab 14): Rosenblatt, lr 0.1, 50 epochs, 7 base features (entropy, length, char-class fractions, known-prefix; **no UUID/hash flags**), convergence verified on separable data and cross-checked vs sklearn `Perceptron`; `engine/ml/strfeat.py` (16-feature set for the MLP); `scripts/gen_secrets.py` -> `data/secrets.csv` (1500 rows: 500 positive, 600 hard negatives = 40%, 400 easy; SYNTHETIC, includes opaque-hex positives so hashes aren't trivially separable). Trained `models/perceptron/v1`: test acc 0.92, F1 0.878, still ~121 mistakes/epoch at epoch 50 (honest plateau). The MLP must beat F1 on `f1_hard` (positives + hard negatives).
- [x] `engine/ml/mlp.py` (Lab 15): MLP input->16->8->1, ReLU/sigmoid, BCE + L2 1e-4, He init, SGD batch 32 lr 0.01 <=300 epochs, early stopping (restores best weights), manual backprop; `gradient_check` < 1e-5 (tested on 5 seeds); two tasks: (A) `train_secret_mlp` 16-feature hard-negative secret check: f1_hard 1.0 vs perceptron 0.878; (B) `train_audit_mlp` go/no-go on `data/audits.csv` (800 rows from `scripts/gen_audits.py`: 23 binary fact flags labelled by the expert system, 5% label noise, 518 BLOCK / 114 WARN / 168 PASS; binary target = BLOCK) agreement with clean expert verdict 0.98 (target >= 0.90). Models saved in `models/mlp_secret/v1`, `models/mlp_audit/v1`. Note: datasets are synthetic, so near-perfect scores mostly show the pipeline works; say so in the report.
- [x] `mypy engine` clean and enforced in CI + `make lint`; `pip install -e ".[dev]"` verified from a clean clone (setuptools `packages = [engine, engine.ml]`; add new subpackages there!)
### M1
- [x] `engine/models.py`: Pydantic v2 `Asset`/`Location`/`Evidence`/`RawFinding`/`Features`/`Finding`/`RuleInfo` (all frozen, `extra=forbid`); `normalize(raws, audit_id, catalog=None)` = stable id `f_`+sha1[:12] over rule_id/asset.ref/canonical url+file+line (unit-separator joined), dedupe keeps highest confidence (ties: confirmed evidence, then source name; order-independent), feature vector, `default_severity` (pinned to `scripts/gen_severity.rule_default` by a test), ASVS/CWE/severity/complexity from an optional `{rule_id: RuleInfo}` catalog; `Finding.ml_row(has_template_fix)` feeds `predict_hours`/`predict_severity`; `tests/test_models.py` (42 tests: id, dedupe, redaction, features, spec example, ML integration)
- [x] `rules/catalog.yaml` + `engine/catalog.py` + `rules/asvs_4.0.3_subset.json` + `scripts/vendor_asvs.py`: 28 finding rules (RLS-001..003, BUN-001..003, SEC-001..003, AUTH-001..002, CODE-001, XSS-001, SQLI-001, HDR-001..004, CORS-001, RATE-001..002, DEP-001, LLM-001..003, AWS-001..003) with ASVS 4.0.3 id, CWE, default_severity 1..4, exploit_complexity, fix_id, template_fix, notes; `load_catalog()` -> `Catalog(.rules, .cwe, has_template_fix(), by_fix())`, `.rules` plugs into `normalize(..., catalog=)`; strict loader (duplicate keys, unknown CWE/fix/sensor, null mapping needs notes); `tests/test_catalog.py` (28 tests incl. offline ASVS verification)
- [x] `engine/graph_builder.py`: `build_graph(findings, site=, catalog=)` -> `Build(graph, facts, fix_targets, unmapped)`; one pass, order-independent (findings sorted by id, commutative edge merges: min effort, max likelihood, union evidence/fix_ids); handles all 28 catalog rules (`GRAPH_RULES`/`FACT_ONLY_RULES`/`NO_EFFECT_RULES`, a test pins them to the catalog); fix keys `"<fix_id>@<asset ref>"` (e.g. `F-RLS-01@public.profiles`), `to_fixes(build, hours)` -> planner `Fix` list; `scenario.demo_findings()` feeds it; `tests/test_graph_builder.py` (26 tests: A*==Dijkstra on built graph, facts grounded in finding ids, shuffle invariance, patching a fix removes the path, verdicts via chaining)
- [x] FastAPI app `api/` (`app.py`, `pipeline.py`, `narrative.py`, `report.py`, `auth.py`, `settings.py`, `main.py`; `make api` = uvicorn): every section 8 endpoint on fixture data (`FixtureSource` replays `scenario.demo_findings()`; `FindingSource` protocol is the seam for M2 sensors). Owner-scoped in-memory store, 60 req/min + 5 audits/hr limits, Supabase HS256 JWT mode (stdlib only), `PROBES_ENABLED` kill switch, audits refused (409) for unverified targets. `/plan` returns ordered cards (issue sentence, `~N min` badge, severity, has_pr, state) + `later` + `verified`; `compare=true` adds greedy and GA plans. `/fixes` returns the per-tool prompt with a curl acceptance test; `/rescan` re-collects, rebuilds, re-runs A* and returns the delta (verified only if targets gone and no new critical). `/report?format=md` = SECURITY_REPORT.md. `tests/test_api.py` (28 contract tests incl. owner isolation, rate limits, JWT attacks, retest loop to PASS)
- [x] Fixtures for all 34 rules: `engine/rule_fixtures.py` (`FACT_FIXTURES` minimal facts + conclusion per rule; `FINDING_FIXTURES` sensor-shaped findings per rule); `tests/test_rule_fixtures.py` checks per rule: fires exactly that rule, every premise is necessary, backward chaining proves it grounded in finding ids, and findings -> normalizer -> graph builder -> chaining derives it end to end. R10 (injectable LLM alone) is intentionally verdict-neutral per spec section 6
### M3-M5 (not started)
- [x] M2a: `sensors/ssrf.py` (guard: loopback/RFC1918/link-local/CGNAT/IPv6 incl. IPv4-in-IPv6, NAT64, 6to4, numeric host tricks, port+scheme allowlist, every DNS answer must be public), `sensors/client.py` (`GuardedClient`: kill switch -> ownership gate -> 300-request budget + per-route cap -> resolve+check -> connect to the PINNED validated IP with SNI = hostname -> manual redirects max 3 each re-validated -> body cap; `verify_only` mode may fetch only the token URL), `sensors/verify.py` (DNS TXT on host/parents or exact-token `.well-known` file, rejects HTML/reflecting 404s); API: `create_app(url_check=)` refuses SSRF targets with 422, consent log on `TargetRec`, 30-day re-verification enforced on `POST /audits`. Tests: `test_ssrf.py`, `test_client.py`, `test_verify.py`, 2 in `test_api.py`.
- [x] M2b: `demo_target/` (`PLANTED` = 17 flaws -> rule ids; `site.py` virtual app + PostgREST via `httpx.MockTransport`; `secrets.py` runtime-built synthetic credentials so no secret-looking literal is committed), `sensors/base.py` (`SensorContext`, `run_sensors`: errors/timeouts logged to `ctx.errors`, never abort), `sensors/secretscan.py` (JWT role decode, provider prefixes, entropy + perceptron gate; UUID/SRI/commit hash ignored), `sensors/s5_headers.py` (HDR-001..004, CORS-001 via GET+OPTIONS with hostile Origin), `sensors/s2_bundle.py` (same-origin scripts only, BUN-001/002/003, hands project URL + anon key (memory only) + `.from()` table hints to S3), `sensors/s3_rls.py` (GET-only, RLS-001, columns only, project host allowlist `*.supabase.co|in` or the verified host), `sensors/dryrun.py` (`dry_run_context()`). `tests/test_sensors_web.py` (18 tests)
- [x] M2c: `sensors/s1_repo.py` (working tree SEC-001/SEC-003 + `git log -p` history SEC-002; gitleaks used only if on PATH), `sensors/s4_static.py` (AUTH-001/002 route heuristics, CODE-001, XSS-001, SQLI-001, SQL-migration RLS-002/RLS-003; true negatives tested), `sensors/gitclone.py` (https only, SSRF-checked, depth 50, no hooks/submodules/redirects), `sensors/source.py` (`SensorSource`, `.dry_run()`), `api/live.py` + `api/main.py` (`SENSORS=live|dry_run`), `python -m sensors --dry-run` / `make sensors-dry`. API passes `verified` + `repo_url` to sources via `pipeline.collect_options` (user options cannot override). `tests/test_sensors_repo.py` (24), 3 API tests. Demo dry run: 22 findings, 10 requests, BLOCK
- [x] M3: Supabase schema + RLS (section 4 SQL) in `supabase/migrations/0001_initial_schema.sql` (`tests/test_schema.py` 4 tests), `CORSMiddleware` in `api/app.py`, Next.js 14 App Router UI in `web/` (`/`, `/targets`, zero-tab `/audits/[id]`, `/audits/[id]/inspector` with React Flow + Recharts + proof tree + alpha-beta/greedy/GA + K-means + ML cards)
- [x] M4: per-rule fix prompts for all 28 rules (`api/narrative.py`, `F-XSS-01`/`F-SQLI-01`/`F-AWS-03` in `catalog.yaml`), deterministic PR templates (`api/fixes.py`: `F-RLS-01`, `F-HDR-01`, `F-SEC-01`, `open_github_pr`), affected-only sensor rescan (`api/pipeline.py`, `sensors/source.py`, `tests/test_fixes.py` 8 tests)
- [x] M5 (stretch code): OpenRouter free LLM adapter (`api/llm.py`, `openrouter/free`, `$0.50` cap, redaction), S6/S7/S9 sensors (`sensors/s6_ratelimit.py`, `sensors/s7_deps.py`, `sensors/s9_aws.py`), `F-RATE-01`/`F-ENV-01` PR templates, PDF report export (`GET /audits/{id}/report?format=pdf`), `tests/test_m5.py` (remaining human tasks: 100 hand-labelled Juice Shop rows, competitor benchmark screenshots, lab report)
- [x] Continuous: `README.md` (Mermaid architecture diagram, 11-lab table, cost/latency/limits), `docker-compose.yml` + `Dockerfile.api` + `web/Dockerfile`, full-stack `.github/workflows/ci.yml`, `Makefile` (`demo`, `stack`, `web`, `api`, `sensors-dry`)

## Definition of done (section 2) status
- [ ] `make demo` starts full stack (currently runs engine demo only)
- [x] `/audits/[id]` flat card UI
- [x] `/audits/[id]/inspector`
- [x] 4h plan ordered by alpha-beta vs greedy shown in inspector
- [x] Fix PR opened + `Verified fixed` loop
- [ ] Every lab algorithm: unit test + library cross-check + chart/table (done: BFS, DFS, greedy, A*, minimax, alpha-beta, chaining)
- [ ] Benchmark table with screenshots
- [ ] CI dogfooding, README, architecture diagram, cost/latency figures

---

# Launch-Readiness Auditor: Antigravity Build Spec (v3)

**Date:** Dec 13, 2026  
**Author:** @Rayyan Mustafa  
**Architecture:** Graph Reasoning Inside `engine/`, Flat VibeEval/CheckVibe Fix Cards in UI

---

## 1. Product, positioning, competitors

**One line:** the Launch-Readiness Auditor runs an attack-path graph and adversarial fix planner inside `engine/`, then flattens the result into plain-English fix cards showing which single route leaks a builder's data and which fixes fit in the hours they have. It also opens fix pull requests and proves, by re-scanning, that the leak is gone.

**Who it is for:** self-serve core is AI-assisted indie builders shipping with Cursor, v0, or Claude Code (typically Next.js + Supabase) who can verify a domain and paste a fix prompt or review a PR. Pure non-technical founders (Lovable / Bolt) who do not want to touch DNS records, SQL, or pull requests are served by the 490 USD human-verified audit.

**Why this exists (it is also an AI-lab final project):** the course (SZABIST AI Lab, 15 labs) covers Python, BFS, DFS, A*, greedy search, minimax and alpha-beta, genetic algorithms, k-means, forward and backward chaining, linear regression, decision trees, single-layer and multi-layer neural networks. Every mapped lab unit has a real job inside `engine/` (Section 6). The LLM only writes plain-English card sentences, report prose, and fix-prompt wording. It never does the reasoning.

**Positioning sentence:** other tools hand you 100 findings. This one hands you the 3 fix cards that close the route leaking your data in 4 hours.

> **Core UI rule in v3: match VibeEval and CheckVibe simplicity 1-to-1**  
> Neither CheckVibe nor VibeEval renders node-and-edge graphs in its dashboard. Both intentionally flatten findings into plain-English lists or compact 3-step cards (`The issue` -> `Your next step` -> `Retest the fix`) so a builder goes straight from what broke to pasting a fix into Cursor, Lovable, or Claude Code. In v3, `/audits/[id]` has **ZERO tabs, ZERO graphs, ZERO charts, and ZERO AI-course jargon**. Every graph, proof tree, and ML model card lives exclusively under the separate footer route `/audits/[id]/inspector` for the SZABIST AI Lab demo and manual 490 USD audits.

### Competitor map & frontend UI comparison (checked 13 Dec 2026)

| Player | What it does | Frontend UI & fix display | Price | Gap we exploit |
| :--- | :--- | :--- | :--- | :--- |
| **Lovable security scan** | Static Quick and Deep scans (RLS, secrets, auth, injection). Runtime testing via paid Aikido pentest integration. States it cannot guarantee security. | No graph (simplified UI): Security view grouping Critical, Warning, and Info items with Fix, Fix all, and Add to chat buttons, plus a Pentest history status card. | Built-in scan free; fixes/chat use credits; Aikido pentest billed separately | Static-only natively; no cross-layer app-to-DB path ranking or hours budget |
| **CheckVibe** | 100+ live checks (incl. live Supabase RLS probing), optional repo scanning, PR review, AutoFix PRs (Team tier), uptime monitoring, REST API & MCP. | No graph (simplified UI): impact-ranked queue across 6 categories, copy-paste AI fix prompts, one-click AutoFix PRs, inline PR diff comments, re-scan on push. | Starter listed at 29 EUR/mo in June 2026 comparison (earlier draft noted 24 EUR/mo; verify at benchmark) | Static impact ranking rather than graph path chaining or an hours-budgeted minimax planner |
| **VibeEval** | Live URL scan with headless browser agent behind auth walls, RLS and cross-role exploit-path chaining with PoC capture, regression diffs. | No graph (simplified UI): 3-line cards (`The issue`, `Your next step`, `Retest the fix`), `SECURITY_REPORT.md` / PDF export, and regression diffs. | Surface scan / 14-day trial free; Pro 19 USD/mo, Team 79 USD/mo, Lifetime 199 USD (June 2026 comparison; re-verify) | No repo access or template PRs; no deterministic hours-budget fix solver |
| **Aikido** | SAST, secrets, dependencies, AI pentesting, and cloud attack-path analysis. | Yes (cloud/infra graph): interactive graph tracing internet/CDN ingress to pods, functions, VMs, IAM permissions, and secrets. | Free for 2 users; Basic 300 USD/mo (10-user minimum) | Targets cloud/container workloads rather than Next.js bundle + Supabase RLS; priced for teams |
| **Prowler** | Open-source cloud/IaC/K8s/SaaS scanner, ThreatScore, toxic combinations, Attack Paths on Neo4j/Cartography (or Amazon Neptune), Lighthouse AI. | Yes (cloud/AWS graph): ThreatScore, compliance percentages, Attack Paths graph explorer, AI explanations, and PR status. | CLI free; Cloud 79 USD per account/mo | Cloud/infra layer only; heavy Neo4j/Neptune stack |
| **DIY kits** | Checklists, ZAP | No graph: static checklists or raw scanner alert tables. | 0 to 10 USD | No automation or cross-layer reasoning |

Snyk and Semgrep were not opened in this research; Wiz sits in the enterprise CNAPP category with agentless cloud attack-path graphs from external exposure to crown-jewel stores. Because competitors intentionally simplify their frontends, Section 12 requires a hands-on benchmark run before any public comparison claim is made.

### What competitors converge on (table stakes, including the simple UI)

- A flat, plain-English findings list or 3-line fix card (no graph forced on the builder).
- Copy-paste AI fix prompts (for Cursor, Lovable, Antigravity, Claude Code) or deterministic PRs.
- A free surface scan or trial as lead generation.
- Cloud-layer attack-path graphs among DevSecOps/CNAPP tools (Aikido, Prowler, Wiz).

### Our edge (engine-side intelligence, card-simple presentation)

1. **App-to-database cross-layer attack paths:** code, client JS bundle, decoded JWT/secret, auth route, Supabase role, and `db_table` chained inside `engine/` (no Neo4j needed), then flattened into one plain-English sentence on each card.
2. **Optimal fix ordering under an hours budget:** alpha-beta minimax planner selects which cards fit inside the builder's chosen hours budget (default 4 hours).
3. **Explainable launch verdict with a proof tree:** backward chaining grounded in sensor finding IDs (rendered in `/audits/[id]/inspector` for lab grading and paid audits).
4. **Verified fix loop:** re-scan confirms the finding is gone and no new critical issue appeared; flips the card badge to `Verified fixed` and logs before/after graphs in the inspector.
5. **Adversarial LLM fuzzing:** prompt-injection fuzzing of the app's own LLM endpoint with a genetic algorithm.
6. **Hybrid model:** free self-serve scan plus human-verified 490 USD audit for non-technical founders.

---

## 2. Scope, constraints, assumptions, definition of done

The project ships as one working product with a demo path running end to end on a deliberately vulnerable demo target. Section 11 orders the work so a deadline-safe core exists after the first two weekends and the rest layers on top.

| Constraint | Value | Consequence for the build |
| :--- | :--- | :--- |
| Builder | One student using Antigravity as the coding agent | Small modules, strict tests, zero UI bloat |
| Time | Weekends only (home about 10 pm on weekdays). Final submission date not yet known | Milestones in Section 11 are weekend-sized, each demoable |
| Hardware | 2015 laptop, Core i5-5200U, 8 GB RAM | No local LLMs, no heavy training, Docker Compose kept to 3 containers max |
| Budget | 0 USD | Free tiers only (Supabase, Vercel or own VPS, GitHub Actions). LLM calls capped and cached |
| Libraries | Allowed | Use libraries for plumbing. Lab algorithms are still written by hand (rule below) |
| Data | No real client or patient data | Synthetic data and deliberately vulnerable apps only |

**Hard rule for the lab algorithms:** Written from scratch in `engine/` with `numpy` only, each with unit tests: BFS, DFS, greedy best-first, A*, minimax, alpha-beta, genetic algorithm, k-means, forward chaining, backward chaining, linear regression, decision tree (CART), perceptron, multi-layer perceptron. Libraries (`networkx`, `scikit-learn`) appear only in tests as cross-checks and evaluation baselines.

| Tier | Contents |
| :--- | :--- |
| **MUST** | Graph model, BFS, DFS, greedy, A*, expert system (forward and backward chaining), minimax with alpha-beta, normalizer, 5 sensors (S1-S5), FastAPI, zero-tab card UI on `/audits/[id]`, separate `/audits/[id]/inspector` route (graph + verdict proof tree), fix prompts, verification loop on one fix, `SECURITY_REPORT.md` export |
| **SHOULD** | k-means fix sprints, linear regression for hours, decision-tree severity, perceptron secret detector, RLS and headers PR templates, benchmark against three competitors |
| **STRETCH** | GA prompt-injection fuzzer, MLP go/no-go classifier, AWS sensor, rate-limit and env-cleanup PR templates, GA fix-plan baseline, PDF report |

**Out of scope (do not build):** Kubernetes, Terraform, multi-account AWS, model fine-tuning, running code from a scanned repository, auto-merge, writes to any production database, scanning an unverified target, billing and payments, and any multi-tab navigation bar or graph widget on the default builder page.

### Definition of done

- [ ] One command (`make demo`) starts the stack and loads the demo target with seeded findings.
- [ ] `/audits/[id]` displays only the compact verdict bar, ordered 3-section plain-English fix cards, collapsed later items, and `SECURITY_REPORT.md` export (no tabs, no graphs, no charts).
- [ ] `/audits/[id]/inspector` renders the React Flow attack graph (red A* path), expansion comparison, backward-chaining proof tree, before/after verification diff, and ML model cards.
- [ ] The fix cards for a 4-hour budget are ordered by alpha-beta and compared against a greedy baseline in the inspector.
- [ ] At least one fix PR is opened on the demo repository; after re-scan, the card flips to `Verified fixed` and the inspector shows the path removed.
- [ ] Every lab algorithm has unit tests, a library cross-check, and a chart or table in the report.
- [ ] Benchmark table against CheckVibe, VibeEval, and Lovable security scan exists with screenshots.
- [ ] Product passes its own CI audit (dogfooding) with zero critical findings; README, architecture diagram, limits, what-broke notes, and cost/latency figures exist.

---

## 3. Architecture and stack

The pipeline is unchanged under the hood: sensors collect raw findings, the normalizer unifies them, the graph builder models the target, the reasoning engine runs the lab algorithms, the fix engine creates and verifies repairs, and the API serves JSON to two clean frontend routes.

| Layer | Choice | Notes |
| :--- | :--- | :--- |
| Engine and API | Python 3.11, FastAPI, Pydantic v2, uvicorn | One service. `engine/` has zero web imports so it runs and tests standalone |
| Numerics | `numpy`, `scikit-learn` (baselines only), `networkx` (cross-checks only) | Lab modules never import `networkx` or `sklearn` |
| HTTP probes | `httpx` (async), `dnspython` | All outbound probes pass the SSRF guard (Section 10) |
| Static scanning | `gitleaks` and Semgrep OSS via subprocess | Static only. Never execute scanned code |
| Dependency data | OSV API or `npm audit --json` | Optional sensor |
| Cloud | `boto3` (read-only), `moto` for tests | Optional sensor, Section 5 |
| Git | PyGithub plus `git` CLI in a temp clone | PR-only writes |
| Dashboard | Next.js (App Router), TypeScript, Tailwind; `@xyflow/react` and Recharts imported only in `/audits/[id]/inspector` | Keeps `/audits/[id]` fast, lightweight, and identical in simplicity to VibeEval / CheckVibe |
| Database | Postgres on Supabase free tier | RLS enabled on every table (dogfooded) |
| LLM | Provider adapter (Claude or Gemini API) | Phrases card summaries, report prose, and fix-prompt wording only; cost logged per call |
| CI | GitHub Actions | `pytest`, `ruff`, `mypy` (engine), Next build, and repo self-scan |
| Deploy | Dashboard on Vercel, API in Docker on existing VPS (or Fly.io) | Compose file: `api`, `db` (local dev), `dashboard` |

- **Separation of concerns:** Sensors return raw findings only and never decide severity.
- **Normalizer:** Normalizer maps raw findings to the `Finding` schema, dedupes, and computes feature vectors.
- **Graph builder:** Graph builder constructs nodes and weighted edges inside `engine/` (Section 4).
- **Reasoning engine:** Reasoning engine runs BFS, DFS, greedy, A*, minimax/alpha-beta, chaining, k-means, GA, and ML models deterministically given a seed.
- **Fix engine:** Fix engine produces prompts and deterministic PRs, then re-runs affected sensors to verify.

---

## 4. Data model and graph model

Every finding becomes a `Finding` record. The graph builder converts findings and target metadata into a directed weighted graph used strictly inside `engine/` (and visualized only on `/audits/[id]/inspector`).

### Finding schema (JSON)

```json
{
  "id": "f_9c1e",
  "audit_id": "a_01",
  "source": "probe.supabase_rls",
  "rule_id": "RLS-001",
  "title": "Table 'profiles' readable by anon role",
  "asset": { "type": "db_table", "ref": "public.profiles" },
  "location": { "url": "https://demo.example/rest/v1/profiles", "file": null, "line": null },
  "evidence": { "redacted": true, "columns": ["id", "email", "phone"], "row_count_probe": 1 },
  "cwe": "CWE-862",
  "asvs": "V4.1.1",
  "confidence": 0.95,
  "severity_raw": 3,
  "features": {
    "exposure": 1.0,
    "data_sensitivity": 0.9,
    "auth_required": 0,
    "exploit_complexity": 1,
    "evidence_confirmed": 1,
    "asset_type": "db_table"
  }
}
```

Never store row contents or full secrets. Store column names, a readable/writable boolean, and for secrets only the first 4 characters plus a SHA-256 hash.

### Graph nodes, edges, and A* heuristic

| Node type | Meaning |
| :--- | :--- |
| `internet` | Attacker start node (exactly one per audit) |
| `route` | HTTP route or page |
| `bundle` | Public JavaScript bundle |
| `secret` | Leaked key or token (including decoded JWT role claim) |
| `role` | Database role: `anon`, `authenticated`, `service_role` |
| `db_table` | Database table with `pii` flag and sensitivity in $[0, 1]$ |
| `llm_endpoint` | Endpoint calling an LLM |
| `aws_iam_role`, `aws_bucket`, `aws_sg`, `aws_db` | Cloud assets |
| `crown_jewel` | Boolean flag on any node holding data worth protecting |

| Edge kind | Meaning |
| :--- | :--- |
| `exposes` | `internet` to `route`, or `route` to `bundle` |
| `leaks` | `bundle` or repo to `secret` |
| `grants` | `secret` to `role` |
| `reads`, `writes` | `role` to `db_table` |
| `bypasses_auth` | `route` to `route` or `role` (inverted auth logic or missing check) |
| `injects` | `internet` to `llm_endpoint`, then `llm_endpoint` to tool or table |
| `assumes` | `iam` role to `iam` role |
| `network_reaches` | `internet` to `aws_sg` to `aws_db` |

Every edge carries `effort` (int $1\dots 10$), `likelihood` ($0\dots 1$), `evidence` (finding IDs), `fix_ids`, and `patched` (bool). Search edge cost is `effort`; planner path risk is $\text{impact}(\text{target}) \cdot \prod \text{likelihood}$. Heuristic: $h(n) = \text{min\_edge\_effort} \cdot \text{hops}(n)$, where $\text{hops}(n)$ is BFS hop count from $n$ to the nearest crown jewel on the reversed graph (admissible and consistent; tests assert A* cost equals Dijkstra cost).

### Postgres tables (RLS enabled on every table, policy `owner_id = auth.uid()`)

```sql
create table targets (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  base_url text not null,
  repo_url text,
  verify_token text not null,
  verified_at timestamptz,
  created_at timestamptz default now()
);

create table audits (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  target_id uuid not null references targets(id),
  status text not null default 'queued',
  options jsonb not null default '{}',
  readiness_score int,
  verdict text,
  started_at timestamptz,
  finished_at timestamptz
);

create table findings (
  id text primary key,
  owner_id uuid not null,
  audit_id uuid not null references audits(id),
  source text,
  rule_id text,
  title text,
  asset jsonb,
  location jsonb,
  evidence jsonb,
  severity_raw int,
  severity_pred text,
  cluster int,
  hours_pred numeric,
  features jsonb,
  state text default 'open'
);

create table graph_nodes (
  audit_id uuid,
  id text,
  type text,
  props jsonb,
  owner_id uuid,
  primary key (audit_id, id)
);

create table graph_edges (
  audit_id uuid,
  id text,
  src text,
  dst text,
  kind text,
  effort int,
  likelihood numeric,
  fix_ids text[],
  patched bool default false,
  owner_id uuid,
  primary key (audit_id, id)
);

create table fix_plans (
  id uuid primary key default gen_random_uuid(),
  audit_id uuid,
  owner_id uuid,
  budget_hours numeric,
  algorithm text,
  steps jsonb,
  nodes_visited int
);

create table fixes (
  id uuid primary key default gen_random_uuid(),
  audit_id uuid,
  owner_id uuid,
  finding_id text,
  kind text,
  pr_url text,
  branch text,
  status text,
  verified bool default false,
  delta jsonb
);

create table llm_calls (
  id bigserial primary key,
  owner_id uuid,
  audit_id uuid,
  purpose text,
  model text,
  tokens_in int,
  tokens_out int,
  cost_usd numeric,
  latency_ms int,
  created_at timestamptz default now()
);

create table training_samples (
  id bigserial primary key,
  owner_id uuid,
  kind text,
  features jsonb,
  label text,
  hours_actual numeric,
  source text,
  created_at timestamptz default now()
);
```

---

## 5. Sensors: how findings enter the system

Sensors only observe and report (`async def run(target, ctx) -> list[RawFinding]`), enforcing a hard timeout and request budget. No probe runs until ownership is verified (Section 10).

| # | Sensor | Input | Method | Produces | Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| S1 | Repo secrets | Cloned repo | `gitleaks` via subprocess, plus the Rosenblatt perceptron secret classifier from Lab 14 (which uses Shannon entropy as one of its input features) | `secret` nodes, keys in git history | MUST |
| S2 | Bundle secrets | Deployed URL | Fetch HTML, collect script URLs, download bundles, regex plus entropy, decode JWT role claim (`service_role` in bundle is critical) | `bundle`, `secret`, `grants` edge to role | MUST |
| S3 | Supabase RLS probe | Project URL and anon key from S2 | GET PostgREST root to list tables, then `GET /rest/v1/<table>?select=*&limit=1` as anon; read-only, row contents discarded, column names kept | `db_table` nodes with `reads` edges from `anon` | MUST |
| S4 | Static code scan | Cloned repo | Semgrep OSS with OWASP rules plus custom rules: route handler without auth check, `dangerouslySetInnerHTML`, `service_role` in client code, raw SQL concat | `route` findings, `bypasses_auth` edges | MUST |
| S5 | Headers and CORS | Deployed URL | GET and OPTIONS checking CSP, HSTS, `X-Content-Type-Options`, `frame-ancestors`, CORS wildcard with credentials | header findings | MUST |
| S6 | Rate-limit probe | Login or API route | Send 30 requests in 30 seconds from one IP and record status codes (hard cap 30/route/audit) | missing rate limit finding | SHOULD |
| S7 | Dependencies | `package.json` and lockfile | OSV API batch query or `npm audit --json` (no install scripts executed) | dependency findings | SHOULD |
| S8 | LLM endpoint | App chat route URL | GA fuzzer (Section 6, Lab 9) with canary system prompt on demo target | `llm_endpoint` node, `injects` edges | STRETCH |
| S9 | AWS | Read-only role ARN or `moto` | `boto3` checks: S3 public access/ACLs, wildcard IAM policies, SGs open to `0.0.0.0/0` on `22`/`3306`/`5432`, public RDS | `aws_*` nodes and edges | STRETCH |
| S10 | Generic importers | SARIF or Prowler JSON | Parse and map to `Finding` schema | any | STRETCH |

Every sensor supports `--dry-run` fixtures; redacts secrets at source; sends `User-Agent: LaunchAuditor/0.1 (+contact url)`; shares a 300-request per-audit budget; and logs errors to `sensor_errors` without aborting the audit. Normalizer computes stable ID `sha1(rule_id + asset.ref + location)`, keeps highest confidence, builds features, and attaches ASVS/CWE from `rules/catalog.yaml`.

---

## 6. AI engine: all 11 mapped lab units (Labs 1-3 grouped; Lab 8 omitted)

Every technique lives in `engine/` using `numpy` only, runs deterministically with a seed, and feeds either the card order/copy on `/audits/[id]` or the visual inspection panels on `/audits/[id]/inspector`.

| Lab | Technique | Module | Job in the product | Where visible |
| :--- | :--- | :--- | :--- | :--- |
| 1 to 3 | Python, data structures | whole package | Graph as dict of lists, edges as frozen dataclasses | Internal only |
| 4 | BFS | `engine/search.py` | Fewest-hop route from internet to crown jewel | Inspector only |
| 5 | DFS | `engine/search.py` | Enumerate all attack paths, find role-assumption cycles | Inspector only |
| 6 | Greedy best-first and A* | `engine/search.py` | Cheapest attack path; flattened into 'The issue' card text | Card text (UI) + chart (Inspector) |
| 7 | Minimax and alpha-beta | `engine/adversarial.py` | Picks which fix cards fit inside the chosen hours budget | Card order (UI) + pruning (Inspector) |
| 9 | Genetic algorithm | `engine/ga.py` | Evolves prompt-injection payloads; baseline fix-plan optimizer | Inspector only |
| 10 | K-means | `engine/kmeans.py` | Groups findings into fix sprints | Inspector only |
| 11 | Forward and backward chaining | `engine/chaining.py` | Expert system with 34 rules (`R01` to `R34`) and proof trees | Verdict badge (UI) + tree (Inspector) |
| 12 | Linear regression | `engine/ml/linreg.py` | Predicts fix minutes shown on each card (`~25 min`) | Time badge (UI) + card (Inspector) |
| 13 | Decision tree | `engine/ml/tree.py` | Classifies severity with readable IF/THEN rules | Severity pill (UI) + rules (Inspector) |
| 14 | Perceptron | `engine/ml/perceptron.py` | Secret-versus-not-secret string classifier | Inspector only |
| 15 | Multi-layer network | `engine/ml/mlp.py` | Hard-negative secret check + audit go/no-go second opinion | Inspector only |

- **Labs 4-6 (Search):** BFS (FIFO queue, goal test on generation, reachable); DFS (`dfs_first`, `dfs_all_paths` `max_depth=8`, `max_paths=500` sorted by risk, `find_cycles` via white/grey/black); Greedy ($h$ only) vs. A* ($f = g + h$) vs. Dijkstra ($h = 0$), tested on 200 random graphs.
- **Lab 7 (Minimax & alpha-beta):** State `(applied_fixes, exploited_edges, hours_left, ply)`; defender minimizes and attacker maximizes $\text{impact}(\text{target}) \cdot \exp(-\text{dist})$ with edge weight $-\ln(\max(\text{likelihood}, 10^{-6}))$, depth 6 plies (3 defender, 3 attacker), defender branching capped at 8, tested on 100 random games against unpruned minimax and compared against `greedy_ratio_plan` and GA.
- **Lab 9 (Genetic algorithm):** 9a prompt-injection fuzzer (stretch): 3-6 genes from `fuzz/fragments.yaml` ($\ge 40$ fragments across 7 categories), pop 20, 10 generations, elitism 2, tournament $k=3$, crossover $p=0.8$, replace $p=0.15$, insert/delete $p=0.05$; hard stop 200 calls at 500 ms spacing. 9b fix-plan baseline: bit-string chromosome, pop 40, 60 generations.
- **Lab 10 (K-means):** k-means++ init, `n_init=10`, `max_iter=100`, `choose_k` over `range(2, 7)` via elbow and hand-written silhouette checked against `sklearn`.
- **Lab 11 (Forward & backward chaining):** Forward chaining reaches fixpoint with `derived_by[fact] = (rule_id, premise_facts)`; backward chaining `prove(goal, facts, rules, depth=12)` builds proof trees down to finding IDs. Closed-world negation sets verdict `BLOCK`, `WARN`, or `PASS` across 34 rules (`R01` to `R34`).

| Rules | Meaning |
| :--- | :--- |
| `R01` to `R03` | `table_readable_by(?t, anon)` with PII gives `public_pii_exposure`; RLS off + anon read gives `broken_access_control`; RLS off + anon write gives `public_data_tampering` |
| `R04`, `R05` | `service_role` secret in bundle or git history gives `full_db_takeover` |
| `R06`, `R07` | Public anon key + `broken_access_control(?t)` gives `exploitable_without_login(?t)` |
| `R08` | `route_without_auth(?r)` + `route_writes(?r, ?t)` gives `unauth_data_write` |
| `R09` | `login_route(?r)` + `missing_rate_limit(?r)` gives `credential_stuffing_risk` |
| `R10` to `R12` | LLM route + `llm_injectable` gives `llm_prompt_injection`; with tool gives `llm_tool_abuse`; with PII context gives `llm_data_leak` |
| `R13` | CORS wildcard with credentials gives `cross_origin_data_read` |
| `R14` | Missing CSP + XSS sink gives `xss_exploitable` |
| `R15` | Reachable critical dependency gives `known_vuln_exposure` |
| `R16` to `R18` | Public bucket with sensitive data, open DB security group, or assumable wildcard IAM role give cloud exposure facts |
| `R19` to `R27` | `full_db_takeover`, `public_pii_exposure`, `public_data_tampering`, `unauth_data_write`, `llm_data_leak`, `llm_tool_abuse`, `cloud_data_exposure`, `database_internet_exposed`, `cloud_privilege_escalation` give `launch_blocker` |
| `R28` to `R31` | `credential_stuffing_risk`, `xss_exploitable`, `known_vuln_exposure`, `cross_origin_data_read` give `launch_warning` |
| `R32` to `R34` | Missing HSTS, missing `frame-ancestors`, and secret committed in git history no longer in working tree give `launch_warning` |

- **Labs 12-15 (ML models):** Lab 12 `LinearRegression` (normal equation matching `sklearn` to $10^{-6}$, or GD `lr=0.05`, 2000 iters); Lab 13 CART decision tree (Gini, `max_depth=5`, `min_samples_leaf=3`, `export_rules()`); Lab 14 Rosenblatt perceptron (`lr=0.1`, `epochs=50`, omits UUID/hash flags in v1 so hard negatives plateau); Lab 15 pure `numpy` MLP (input -> 16 -> 8 -> 1 sigmoid, ReLU, BCE, He init, batch 32, `lr=0.01`, up to 300 epochs, L2 $= 10^{-4}$, early stopping, gradient check $< 10^{-5}$).

Verify every ASVS and CWE reference against official ASVS 4.0.3 before publishing.

---

## 7. Fix engine: prompts, pull requests, verification loop

Every card exposes a ready-to-paste fix prompt (for Cursor, Lovable, Antigravity, or Claude Code) and, where a deterministic template exists, a one-click `Open PR` button. LLM calls (temperature `0.2`, cached by input hash, logged in `llm_calls`) never write patches and are capped at 0.50 USD per audit.

| Fix id | Removes | Kind | Tier | Implementation |
| :--- | :--- | :--- | :--- | :--- |
| `F-RLS-01` | Tables readable or writable by `anon` | PR | SHOULD | SQL migration only when exactly one owner uuid column exists (`user_id`, `owner_id`, `created_by`, `profile_id`); else prompt-only |
| `F-HDR-01` | Missing security headers | PR | SHOULD | Security-headers module plus `next.config` patch for known simple shape |
| `F-RATE-01` | Missing rate limit on API/login route | PR | STRETCH | `middleware.ts` in-memory token bucket; skipped if middleware exists |
| `F-ENV-01` | Secrets in `NEXT_PUBLIC_*` | PR (partial) | STRETCH | Rename in `.env.example` and server files; client usages prompt-only |
| `F-SEC-01` | Secrets in git | PR + checklist | MUST (prompt) | `.gitignore` patch plus rotation checklist; never rewrites git history |
| `F-AUTH-01` | Route without auth check | Prompt only | MUST | Prompt with file, line, and `curl` acceptance test |
| `F-LLM-01` | Prompt injection | Prompt only | MUST | Separate system/user content, allow-list tools, filter output, no secrets in prompt |
| `F-CORS-01` | CORS wildcard with credentials | Prompt only | MUST | Exact origin allow-list pattern |
| `F-DEP-01` | Vulnerable dependency | Prompt only | SHOULD | Package name and fixed version from OSV |
| `F-AWS-01` | Public bucket | Prompt only | STRETCH | AWS CLI Block Public Access snippet for human execution |
| `F-AWS-02` | Open security group | Prompt only | STRETCH | Rule removal prompt |

```sql
-- F-RLS-01 template (generated only when table has a single uuid owner column)
alter table public.{t} enable row level security;
create policy {t}_owner_select on public.{t} for select using (auth.uid() = {col});
create policy {t}_owner_insert on public.{t} for insert with check (auth.uid() = {col});
create policy {t}_owner_update on public.{t} for update using (auth.uid() = {col}) with check (auth.uid() = {col});
create policy {t}_owner_delete on public.{t} for delete using (auth.uid() = {col});
```

**Verification loop:** clicking `Retest now` on a card calls `POST /audits/{id}/rescan`, re-runs only the affected sensor, rebuilds the graph internally, re-runs A*, records delta JSON (`{resolved, still_open, new, cheapest_path_before, cheapest_path_after, verified}`), and sets `verified = true` only when the targeted finding is gone and zero new critical findings appeared.

---

## 8. API and competitor-identical flat UI

The backend API is unchanged and returns structured JSON over HTTPS with Supabase Auth JWTs (60 req/min, 5 audits/hr per user). The frontend is intentionally split so builders get the exact simplicity of VibeEval and CheckVibe on `/audits/[id]`, with zero tabs and zero graphs.

### Frontend routes (only 4 routes total; zero tab bars)

| Route | Audience | Exact UI elements |
| :--- | :--- | :--- |
| `/` | All visitors | One sentence, target URL/repo input, and button to run a scan (no graph screenshot clutter). |
| `/targets` | Builders | List of registered targets, DNS TXT / `.well-known` check instructions, and `Verified` status badge. |
| `/audits/[id]` | Builders (default product view) | Header strip: verdict pill (`BLOCK` / `WARN` / `PASS`), score, hours dropdown (`1`-`16`, default `4 hours`), and `Download SECURITY_REPORT.md` button. Below it: flat vertical stack of ordered 3-section cards (`The issue` -> `Your next step` [tool dropdown + `Copy fix prompt` + optional `Open PR`] -> `Retest the fix` [`Retest now` button + `Open` / `Verified fixed` pill]). Collapsed `<details>` toggle at bottom for later items outside budget. Zero tabs, zero graphs, zero charts, zero algorithm terms. |
| `/audits/[id]/inspector` | SZABIST AI Lab & 490 USD manual audits only | Reached via a single quiet footer text link (`Technical & lab view`). Renders React Flow attack-path graph (BFS, DFS, greedy, A*, Dijkstra + expansion animation + bar chart), backward-chaining proof tree, alpha-beta vs. greedy/GA comparison, K-means sprints, before/after graph diff, GA fuzzer curve, and the four ML model cards. |

### How backend JSON maps onto each flat card on `/audits/[id]`

| Card element | API source | What the builder sees |
| :--- | :--- | :--- |
| Order & count | `GET /audits/{id}/plan?hours=4` | `Fix #1`, `Fix #2`, ... inside the chosen hours budget (alpha-beta runs silently behind the scenes). |
| Time badge | `findings.hours_pred` | Rounded estimate such as `~25 min` (never called linear regression). |
| The issue | `GET /audits/{id}/paths?algo=astar` + `/verdict` | 1-2 plain-English sentences flattening the A* path (no words like node, edge, A*, or proof tree). |
| Your next step | `POST /audits/{id}/fixes` | Dropdown (`Cursor`, `Lovable`, `Antigravity`, `Claude Code`) + `Copy fix prompt` (includes curl/route acceptance test) + `Open PR` button only when a deterministic template exists. |
| Retest the fix | `POST /audits/{id}/rescan` | `Retest now` button; flips pill from `Open` to `Verified fixed` when resolved with zero new critical issues. |
| Report export | `GET /audits/{id}/report?format=md` | Downloads `SECURITY_REPORT.md` listing what failed, what passed, and what was not tested. |

Supporting API endpoints retained verbatim: `POST /targets`, `POST /targets/{id}/verify`, `POST /audits`, `GET /audits/{id}` (SSE `/events`), `GET /audits/{id}/findings`, `GET /audits/{id}/graph`, `GET /audits/{id}/clusters`, `POST /audits/{id}/fuzz`, `POST /ml/train`, `GET /ml/models`, and `GET /health`.

---

## 9. Datasets, features and training

| Dataset | File | Rows | Used by | Source |
| :--- | :--- | :--- | :--- | :--- |
| Hours to fix | `data/hours.csv` | 600 | Lab 12 | `scripts/gen_hours.py` plus confirmed real rows after each audit |
| Severity labels | `data/severity.csv` | 400 (300 gen, 100 hand) | Lab 13 | Rule-default generator plus 100 hand-labelled OWASP Juice Shop findings |
| Secrets | `data/secrets.csv` | 1500 (500 pos, 1000 neg) | Labs 14 and 15 | `scripts/gen_secrets.py` ($\ge 40\%$ hard negatives: UUIDs, SHA-256, npm integrity, commit hashes) |
| Audit verdicts | `data/audits.csv` | 800 | Lab 15 task B | Fact combination sampler labelled by expert system with 5% label noise |

80/20 split (`seed 42`); numeric features standardized on train split only; saved as `weights.npz` + `meta.json` under `models/{name}/{version}/`. Targets: linear regression $R^2 \ge 0.70$, decision tree accuracy $\ge 0.80$, perceptron plateau reported honestly, MLP hard-negative F1 $>$ perceptron, MLP verdict agreement $\ge 0.90$. Report discloses that initial datasets are synthetic or hand-labelled.

---

## 10. Security, ethics and safety guardrails

- **Ownership and consent:** DNS TXT `launch-auditor-verify=<token>` or `/.well-known/launch-auditor-<token>.txt` required before any network probe; re-checked every 30 days; consent logged. (Pure non-technical founders who prefer not to touch DNS can hand verification over as part of the 490 USD audit.)
- **Probe safety:** Read-only GET with `limit=1`; row contents discarded in memory; max 300 requests/audit, 30/route for rate-limit, 1/500 ms for fuzzer; `User-Agent: LaunchAuditor/0.1`; `PROBES_ENABLED=false` kill switch.
- **SSRF guard:** Resolve hostnames before every request and after each redirect (max 3 redirects); reject loopback, RFC1918 private ranges, link-local (incl. `169.254.169.254`), CGNAT (`100.64/10`), and IPv6 equivalents.
- **Secrets and tokens:** Raw secrets never leave sensors (first 4 chars + SHA-256); tokens encrypted at rest; narrowest GitHub PR scope; LLM receives redacted evidence and $\le 40$-line snippets.
- **Least privilege, static-only & dogfooding:** Read-only IAM policy; scanned repos read statically (`--depth 1`, hooks/submodules disabled); reports state this is an automated review, not a pentest or guarantee; CI dogfoods the repo with RLS verified.

---

## 11. Build plan: weekends, milestones, acceptance tests

| Milestone | Weekend | Deliverables | Acceptance test |
| :--- | :--- | :--- | :--- |
| M0 | Before handoff | Repo scaffold, engine core (search, adversarial, chaining, GA, k-means, ML), demo scenario, unit tests | `make test` green; `python -m engine.demo` prints A* path, alpha-beta plan, and verdict |
| M1 | 13 to 14 Dec | Normalizer, `rules/catalog.yaml`, 34 rules (`R01`-`R34`), FastAPI app on fixture data | Every endpoint returns documented JSON; all 34 rule fixtures pass |
| M2 | 20 to 21 Dec | Demo target repo with planted flaws, sensors S1-S5 with dry-run fixtures, ownership verification, SSRF guard | Finds planted issues; zero outbound requests when unverified; SSRF tests pass |
| M3 | 27 to 28 Dec | Supabase schema with RLS; flat zero-tab `/audits/[id]` card UI + separate `/audits/[id]/inspector` route (graph animation & proof tree) | Builder sees only clean 3-section cards on `/audits/[id]`; lab demo works on `/inspector` |
| M4 | 3 to 4 Jan | Fix prompts for every rule, RLS and headers PR templates, Retest loop, k-means, regression, tree, perceptron, inspector ML cards | PR opened on demo repo; Retest flips card to `Verified fixed` and removes path in inspector |
| M5 | 10 to 11 Jan | Stretch: MLP, GA fuzzer, AWS sensor with `moto`, rate-limit/env templates, PDF report, competitor benchmark, report draft | Benchmark table with screenshots, fuzzer chart, report draft complete |
| Continuous | Every weekend | README, architecture diagram, what-broke notes, cost/latency metrics, CI dogfooding | CI green and self-scan has zero critical findings |

**Cut order if time runs out:** (1) PDF report, (2) AWS sensor, (3) rate-limit and env templates, (4) MLP verdict task, (5) GA fuzzer, (6) MLP and perceptron, (7) decision tree and regression, (8) k-means, (9) headers PR template. Never cut: graph model, BFS, DFS, greedy, A*, chaining, minimax with alpha-beta, the flat 3-section card UI on `/audits/[id]`, one verified fix with before/after diff in `/inspector`, and the benchmark table.

---

## 12. Testing, benchmark, demo script, lab report outline

Test pyramid covers unit tests vs. `networkx`/`scikit-learn`, seeded property tests, 34 rule fixtures, MLP gradient check ($< 10^{-5}$ relative error), Pydantic contract tests, sensor/SSRF tests, Playwright E2E (asserting zero canvases/tabs on `/audits/[id]` and working graph/proof controls on `/audits/[id]/inspector`), and CI security/RLS tests.

Same-day benchmark compares CheckVibe, VibeEval, and Lovable security scan on the demo target ($\ge 12$ planted flaws), recording UI format (flat cards/list vs. graph), cross-layer path, budget ordering, proof tree, and verified fix loop.

**7-minute demo:**
- `(0:30)` show CheckVibe/VibeEval flat card workflow;
- `(1:00)` open `/audits/[id]` showing the exact same zero-tab flat card simplicity and `BLOCK` verdict;
- `(0:45)` click `Copy fix prompt`, open PR, and click `Retest now` to flip to `Verified fixed`;
- `(0:15)` click footer link `Technical & lab view` to open `/audits/[id]/inspector`;
- `(1:30)` play A* vs. BFS expansion animation & bar chart;
- `(1:00)` expand backward-chaining proof tree;
- `(1:00)` show 4-hour alpha-beta vs. greedy baseline and before/after graph diff;
- `(1:00)` show one ML model card and close with the 490 USD verified audit offer.

---

## 13. Startup plan: pricing, go-to-market, validation

| Anchor | Price |
| :--- | :--- |
| Apify vibe-code scanners | from 0.03 USD per run |
| Gumroad checklist kit | 10 USD one time |
| CheckVibe | Starter listed at 29 EUR/mo in June 2026 comparison (earlier draft noted 24 EUR/mo; re-verify at benchmark) |
| Prowler Cloud | 79 USD per account per month |
| Aikido Basic | 300 USD per month, 10-user minimum |
| Verified audit in the student's roadmap | 490 USD fixed price |

| Step | Offer | Target buyer | Price to test |
| :--- | :--- | :--- | :--- |
| 1 | Free scan, flat 3-section fix cards, `SECURITY_REPORT.md`, open-source CLI | Cursor / Claude Code / v0 builders | Free |
| 2 | Launch plan: 4-hour budget-ordered fix cards, copy-paste prompts, template PRs, one retest | Semi-technical indie builders | Test 29, 49 and 99 USD one time with 10 founders |
| 3 | Verified audit: human setup/DNS check, review of every blocker, up to 2 fix PRs, before/after proof report from `/inspector` | Non-technical or revenue-stage solo founders | 490 USD fixed price (roadmap anchor) |
| 4 | Monthly re-scan and regression alerts | Repeat launch teams after steps 2 and 3 sell | Test after 3 paid audits |

**Validation gates:** Gate A (before lab submission) -- 3 consented real apps scanned with owner confirmation/corrections; Gate B (end of January 2027) -- 10 founder conversations with $\ge 3$ willing to pay; Gate C (end of March 2027) -- 3 paid verified audits (1,470 USD gross at 490 USD each). Target LLM cost under 0.50 USD per audit.