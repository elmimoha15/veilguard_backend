# Third-party scanners: license audit and integration plan

> Status: approved 2026-11-16. Building in steps on `feat/third-party-scanners`. Open questions in section 7 were answered (see "Approved" section).

## Context
The direction changed:
- **Stage 2 attacks are paused.** No test accounts, no writes, no live interaction beyond the Stage 1 read-only count test.
- **Veilguard finds problems by READING** what the customer connects (code, database rules, config). The Stage 1 count test stays as the only live proof.
- **Breadth comes from trusted third-party scanners.** Our engine becomes the coordinator: it runs the tools, removes duplicates and noise, and turns results into plain English, one fix prompt and the "check my fix" loop.

---

## Approved 2026-11-16: answers and build order
**Answers:**
1. Opengrep runs our own rules only.
2. Show the GitHub Advisory Database credit in the app and the PDF.
3. Nuclei runs in Launch Check only, never in the free scan.
4. Leave out TruffleHog and the Trail of Bits rules.
5. Build the Lovable Cloud fallback.
6. Stay on gitleaks for now.

**Extra rule:** the free scan must not touch any database.
- Remove DATABASE_SUPABASE_RLS_OPEN_LIVE and any other live database or row probe from the free scan path.
- The free scan only checks what the site publicly serves (headers, exposed files, keys in the shipped code).
- Add a test that proves the free scan makes no database requests.

**Build:** one branch (`feat/third-party-scanners`, cut from `feat/launch-check-s1` in each repo touched), small commits, **stop after each step** with a short summary. The precision corpus and all tests stay green at every step.
0. Commit the report as `veilguard-backend/docs/THIRD_PARTY_SCANNERS.md` (with these answers).
1. License fixes: THIRD_PARTY_NOTICES.md, the advisory credit (app + PDF), filtering out NC/SA-sourced OSV advisories, and the free-scan no-database change + test.
2. splinter (SELECT queries only) plus the read-based Stage 2 rules (one user sees another's data, paywall skip), with vulnerable and safe fixtures.
3. Opengrep with our own rules, keeping native rules until the corpus matches.
4. Firebase rules linter, after reading its LICENSE file.
5. Nuclei with the curated passive allowlist, Launch Check only.

The Lovable Cloud fallback slots into step 2 (it uses repo migrations as the table list).

## 1. Summary in plain English
- **What we have:** our own engine with 25 checks, plus two outside tools:
  - **gitleaks** (finds leaked keys)
  - **osv-scanner** (finds known holes in packages)
- **Semgrep:** it can run when installed, but only with 2 rules we wrote ourselves. It is not installed in production.
- **Nothing copied:** we have not copied anyone else's rules into our code. Our engine's unique strengths are worth keeping:
  - telling a public key from a real secret
  - the Supabase and Firebase rule analysis
  - the live "can a stranger read this table" count
  - the checks made for AI coding tools
- **What we can add safely:**
  - **Supabase splinter:** the same database checks Supabase's own Security Advisor uses.
  - **Nuclei with its free templates:** for checking the live site, but only a small, gentle list of checks.
  - **Opengrep:** a free engine that runs code rules (we run our own rules with it).
  - **Firebase's official security rules linter:** after we confirm its license file.
- **What we must not use:**
  - Semgrep's own rule library (its license forbids offering it as a service)
  - the archived Opengrep rule pack (it has a "no selling or hosting" clause)
  - Bearer (its license forbids hosted services)
- **Needs a lawyer before use:** TruffleHog (AGPL), Trail of Bits rules (AGPL).
- **What we must fix now:** no license breaks found. Two small gaps:
  - We show package vulnerability text that comes from the GitHub Advisory Database without the credit its license asks for.
  - There's no THIRD_PARTY_NOTICES file.
- **Nothing to remove.**

## 2. Inventory: what Veilguard uses today

### 2a. Our own rule modules (veilguard-scanner `src/rules/`)
| Rule id | What it checks | Unique to us? |
|---|---|---|
| SECRETS_* (hardcoded-secrets) + `engine/secret-matrix.ts` | Real secrets in code/bundles, and telling public keys (Stripe pk_, Supabase anon/publishable, Firebase web config) from real ones (sk_live_, sb_secret_, service role JWTs) | **Yes**: the public-vs-real matrix is our main false-positive edge over generic secret scanners |
| SECRETS_COMMITTED_ENV | A committed `.env` with real values | Partly (gitleaks finds the values; we explain the file) |
| PLATFORM_PUBLIC_SECRET_VAR | Secrets in `NEXT_PUBLIC_*` / `VITE_*` vars | **Yes** (AI-builder specific) |
| DATABASE_SUPABASE_RLS | Tables without RLS, over-permissive USING, SECURITY DEFINER views (from migrations) | Overlaps splinter; ours reads repo SQL, splinter reads the live DB |
| DATABASE_SUPABASE_RLS_OPEN_LIVE | Black-box: public anon key + common table names, can a stranger read rows | **Yes** |
| Launch attack 1 (backend `stranger-access.ts`) | Rules + exact live counts (HEAD, no rows) | **Yes** |
| DATABASE_FIREBASE_RULES_OPEN | `allow …: if true` in firestore/storage rules | Overlaps the Firebase rules linter |
| AUTH_MISSING_CHECK | API route mutates data with no auth check | Mostly ours (heuristic) |
| AUTH_NEXTJS_MIDDLEWARE_BYPASS | CVE-2025-29927 version check | Also covered by osv-scanner |
| API_WEBHOOK_UNVERIFIED / API_WEBHOOK_NO_IDEMPOTENCY | Payment webhooks without signature check / replay guard | **Yes** (repo-level reasoning) |
| API_MASS_ASSIGNMENT | Privileged fields (role, plan, is_paid…) written from request body | Mostly ours |
| INJECTION_SQL / COMMAND / XSS / SSRF | Classic injection sinks | Generic; Opengrep rules could cover |
| BUSINESS_INSECURE_UPLOAD | Uploads without type/size limits | Generic |
| AI_RISKY_RULES_FILE / AI_INSECURE_DEFAULTS | Risky `.cursorrules` / `CLAUDE.md` / `AGENTS.md`; TLS checks disabled | **Yes** |
| DEPENDENCIES_KNOWN_CVE | Tiny hand-verified Next.js CVE floor (facts: CVE ids + ranges) | Covered by osv-scanner |
| WEB_CONFIG_* (headers, exposed files, next.config, source maps) | Live site config | Overlaps Nuclei templates |
| PASS_* (good-practices) | Positive results | Ours |

### 2b. Third-party tools already integrated
| Tool | How it's called | Rules / data | In production? | License |
|---|---|---|---|---|
| gitleaks 8.30.1 | Separate binary, `gitleaks git/dir … --report-format json` (`scanner/src/engine/engines.ts`) | Its built-in default config | **Yes**: pinned + SHA256-checked in `veilguard-backend/worker/Dockerfile`, deep/upload scans | MIT |
| osv-scanner 2.6.0 | Separate binary, `--format json --recursive` | OSV database (queried online; sends package names + versions, never code) | **Yes**: pinned + SHA256 in the worker image | Apache-2.0 (data: per source, see §3) |
| Semgrep | `semgrep scan --config <our semgrep-rules dir>` only when present on PATH | **Our own 2 rules** (`veilguard-scanner/semgrep-rules/injection.yaml`) | **No**: not installed in the worker | Engine LGPL-2.1; our rules are ours |

### 2c. Third-party rules or data copied into our repos
- **No Semgrep registry rules.** `semgrep-rules/injection.yaml` is self-written; its header says "Custom Veilguard Semgrep rules".
- **No gitleaks config, nuclei templates or other rule files found.**
- `known-cve.ts` holds a few CVE ids and version ranges (facts) with summaries we wrote.
- Our repos are `UNLICENSED` (private).

## 3. License table (read from official sources, 2026-11-16)
| Tool | Engine license | Rules / data license | Hosted SaaS use | Conditions | Verdict |
|---|---|---|---|---|---|
| Supabase splinter | PostgreSQL License ("for any purpose, without fee") | Same | Yes | Keep the copyright + disclaimer notice | **Allowed with conditions.** Risk: the bundled `splinter.sql` creates views (a write). We run only its SELECT queries through the read-only Management API, never the view-creating file. |
| gitleaks | MIT | No separate rules license found (config header + README checked; full config only partly read) | Yes | Keep the MIT notice | **Allowed with conditions** (notice). Note: the README says it is "feature complete" and points to a successor ("Betterleaks", license not yet checked). |
| TruffleHog | AGPL-3.0 | Same repo | Unclear | AGPL §13 (network use) applies to modified versions. Its "verification" logs in to third-party APIs with the leaked key. | **Ask a lawyer: not used.** Running it unmodified as a separate program is probably fine under AGPL, but it's unclear and its live key checks use the customer's credentials against outside services, which our rules forbid. |
| osv-scanner | Apache-2.0 | Data: per source. GitHub Advisory DB CC-BY-4.0, OSS-Fuzz CC-BY-4.0, Ubuntu/Alpine CC-BY-SA-4.0, Chainguard/Wolfi CC-BY-NC-ND-4.0 | Yes for the engine. Data: yes for CC-BY. **NC-ND sources: no.** | Apache NOTICE. CC-BY attribution with source + license link. Don't show Chainguard/Wolfi advisories. | **Allowed with conditions:** keep to app-package ecosystems (npm, PyPI…), drop advisories sourced only from NC or SA sources, and credit the GitHub Advisory Database. |
| Opengrep engine | LGPL-2.1 ("act of running … is not restricted") | — | Yes (run unmodified as a binary) | Keep the notice. Changes to the library itself would have to be shared if we distributed them (we don't). | **Allowed with conditions.** |
| Semgrep registry rules | — | Semgrep Rules License v1.0: "may not … make them available to others as a service" | **No** | — | **Not allowed** (confirmed) |
| opengrep-rules (archived) | — | Commons Clause over LGPL-2.1, licensor Semgrep Inc: no right to "Sell", including hosting fees | **No** | — | **Not allowed** |
| Trail of Bits semgrep-rules | — | AGPL-3.0 | Unclear | — | **Ask a lawyer: not used** |
| elttam semgrep-rules | — | MIT (copyright line "Semgrep") | Yes | Keep the notice | **Allowed with conditions**, but mostly not relevant to JS/TS apps; review rule by rule before use |
| 0xdea semgrep-rules | — | MIT | Yes | Notice | Allowed, but C/C++ only, so not relevant |
| Nuclei engine | MIT | — | Yes | Notice | **Allowed with conditions** |
| nuclei-templates | — | MIT (same file, no extra terms in README) | Yes | Notice | **Allowed with conditions.** Risk: many templates are intrusive (fuzzing, exploits). We use a curated allowlist of passive templates only. |
| Trivy / trivy-db | Apache-2.0 | trivy-db Apache-2.0. Upstream NVD/Red Hat/Debian terms not checked. | Yes | NOTICE | Allowed with conditions, but **not needed now** (overlaps gitleaks + osv) |
| OWASP ZAP | Apache-2.0 | — | Yes | NOTICE | Allowed, but **not now**: an active scanner, too aggressive for our "read only" stance |
| Bearer CLI | Elastic License 2.0: "may not provide … as a hosted or managed" service | — | **No** | — | **Not allowed** |
| Firebase `@firebase/eslint-plugin-security-rules` | Apache-2.0 per the npm registry (official LICENSE file **not yet read**) | — | Probably yes | NOTICE | **Verify the LICENSE file first**, then allowed with conditions |

Sources read:
- [splinter](https://raw.githubusercontent.com/supabase/splinter/main/LICENSE)
- [gitleaks](https://raw.githubusercontent.com/gitleaks/gitleaks/master/LICENSE)
- [TruffleHog](https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/LICENSE)
- [osv-scanner](https://raw.githubusercontent.com/google/osv-scanner/main/LICENSE)
- [OSV data sources](https://google.github.io/osv.dev/data/)
- [GitHub Advisory DB](https://raw.githubusercontent.com/github/advisory-database/main/LICENSE.md)
- [Opengrep](https://raw.githubusercontent.com/opengrep/opengrep/main/LICENSE)
- [opengrep-rules](https://raw.githubusercontent.com/opengrep/opengrep-rules/main/LICENSE)
- [Semgrep Rules License](https://semgrep.dev/legal/rules-license)
- [Trail of Bits](https://raw.githubusercontent.com/trailofbits/semgrep-rules/main/LICENSE)
- [elttam](https://raw.githubusercontent.com/elttam/semgrep-rules/main/LICENSE)
- [0xdea](https://raw.githubusercontent.com/0xdea/semgrep-rules/main/LICENSE)
- [Nuclei](https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/LICENSE.md)
- [nuclei-templates](https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md)
- [Trivy](https://raw.githubusercontent.com/aquasecurity/trivy/main/LICENSE)
- [trivy-db](https://raw.githubusercontent.com/aquasecurity/trivy-db/main/LICENSE)
- [ZAP](https://raw.githubusercontent.com/zaproxy/zaproxy/main/LICENSE)
- [Bearer](https://raw.githubusercontent.com/Bearer/bearer/main/LICENSE.txt)
- [Firebase rules plugin (registry listing)](https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/@firebase%2Feslint-plugin-security-rules/codemeta)

## 4. License problems today and fixes
1. **GitHub Advisory Database text without credit (CC-BY-4.0).**
   - Problem: osv-scanner findings show advisory summaries from it.
   - Fix: credit "Vulnerability data: GitHub Advisory Database (CC-BY 4.0)" with a link, wherever dependency findings appear (app + PDF), and in THIRD_PARTY_NOTICES.
2. **Non-commercial or share-alike OSV sources.**
   - Problem: Chainguard/Wolfi are CC-BY-NC-ND; Ubuntu/Alpine are CC-BY-SA.
   - Fix: filter osv-scanner output to app package ecosystems and drop advisories whose only source is one of these. They don't apply to our users' apps anyway.
3. **No notices file.**
   - Fix: add `THIRD_PARTY_NOTICES.md` (MIT gitleaks, Apache osv-scanner) to the backend repo, and a short "Built with open source scanners" credits page on the site.
4. **Semgrep:** nothing to remove. We never used registry rules. The optional semgrep path is replaced by Opengrep (same rule format) running our own rules.

## 5. Integration plan (to build after approval)

### a. Who covers what
| Area | Tool | Our modules |
|---|---|---|
| Secrets | gitleaks (keep) | Keep secret-matrix as the **filter and classifier** over gitleaks results. Keep SECRETS_COMMITTED_ENV and PLATFORM_PUBLIC_SECRET_VAR. Retire nothing. |
| Dependencies | osv-scanner (keep, filtered + credited) | Retire `known-cve.ts` (osv covers it). Keep AUTH_NEXTJS_MIDDLEWARE_BYPASS for its plain-English fix, with dedupe. |
| Supabase database | **splinter** (new, read-only SELECTs over the connected project) | Keep DATABASE_SUPABASE_RLS for repo migrations (Lovable Cloud / no connection). Keep the live count test. Merge overlapping findings (same table + same problem). |
| Firebase rules | **@firebase/eslint-plugin-security-rules** (new, after the license check) | Keep DATABASE_FIREBASE_RULES_OPEN and extend it (see Part 2). |
| Code patterns | **Opengrep** (new binary) running **our own** rules | Move the injection rules into our Opengrep rule pack over time. Keep native versions until the rule pack matches them on the corpus. |
| Live site | **Nuclei** with a curated allowlist of passive templates (exposed files/configs, misconfig, headers, tech detect) | Keep WEB_CONFIG_* where we're more precise (SPA-fallback guard). Dedupe the rest. |
| AI-builder specifics | none | Keep all AI_*, webhook and mass-assignment rules (unique). |

### b. Normalise, dedupe, filter
- Each tool gets a parser in `veilguard-scanner/src/engine/normalize.ts`, which already parses gitleaks/osv/semgrep. They map to our `Finding` (ruleId prefix per tool, `source` enum extended).
- Existing `dedupeKey`/`findingId` merges the same issue from two tools. Tool findings pass through `calibrate.ts` and `suppress.ts` (public-key matrix, evidence-required).
- The precision corpus gets fixtures per tool (a vulnerable and a safe case) and still gates releases.

### c. Free scan vs Launch Check
- **Free scan (public site only, no consent, no database, no Nuclei):** only what the site publicly serves: headers, exposed files, keys in the shipped code. No database or row probe of any kind.
- **Launch Check (paid + connected + consent):**
  - gitleaks, osv-scanner, Opengrep with our rules, splinter (read-only), the Firebase rules linter
  - the full curated passive Nuclei set
  - the Stage 1 live count test

### d. Install, pin, sandbox, update
- All tools are separate binaries in the worker image: Nuclei, Opengrep, gitleaks, osv-scanner. Each is pinned to an exact version plus SHA256, the same pattern as the Dockerfile today.
- The Nuclei templates are a pinned release, downloaded at image build. They're **never committed** to our repos.
- splinter's SELECT queries are fetched at a pinned commit at build time.
- The Firebase plugin is installed as a pinned npm dependency (after the license check).
- **Sandbox:**
  - run as a non-root user inside the existing ephemeral workspace, which is always deleted
  - a per-tool timeout (existing `engineTimeoutMs`)
  - no customer code or data stored
  - Nuclei gets a rate limit and a request cap
- **Updates:** a monthly bump PR. The corpus must pass before merging.

### e. Notices
- `THIRD_PARTY_NOTICES.md` in the backend (and in the image).
- A credits line for the GitHub Advisory Database next to dependency findings.
- An open source credits section on the site.

### f. Cost and time per Launch Check
| Tool | Time | Notes |
|---|---|---|
| splinter | under 5 s | — |
| Firebase linter | under 5 s | — |
| Opengrep, our rules | about 10 to 60 s | — |
| Nuclei, curated passive set | about 20 to 60 s | — |
| gitleaks + osv | unchanged | — |

- **Total:** about +1 minute, adding under $0.02 of Cloud Run per run.
- **Image size:** about +150 MB.
- **Free scan:** unchanged (no new tools).

## 6. Part 2: Stage 2 replaced by read-based checks (planned, not built)
| Check | Detect from | Existing rule | New |
|---|---|---|---|
| **One user sees another user's data** | Supabase policies | DATABASE_SUPABASE_RLS (flags `using (auth.uid() is not null)` and `true`); splinter lints | New rules: SELECT/UPDATE policies on user tables with no owner match (`auth.uid() = <owner col>`); UPDATE/INSERT without `WITH CHECK` owner (a user can reassign rows); `authenticated` + `true` |
| | Firebase rules | DATABASE_FIREBASE_RULES_OPEN (only `if true`) | Extend to `request.auth != null` without a uid match on user collections; recursive wildcards. Use the Firebase linter where it overlaps. |
| | Code | AUTH_MISSING_CHECK (mutations only) | New `AUTH_ID_FROM_REQUEST` (Opengrep rule, ours): queries filtering only by an id from params/body using the service role/admin client, with no owner filter |
| **Paywall skip** | Supabase/Firebase rules | API_MASS_ASSIGNMENT (code side) | New: plan-like columns (plan, is_paid, credits, role, subscription_status) on a table whose owner UPDATE policy has no column restriction or trigger. Firebase: owner can write the user doc including those fields (no `affectedKeys().hasOnly`). |
| | Payment webhooks | API_WEBHOOK_UNVERIFIED, API_WEBHOOK_NO_IDEMPOTENCY | New `PAYWALL_NO_WEBHOOK`: Stripe/Polar/Lemon checkout used but no webhook handler sets paid status server-side |
| | Code | none | New `PAYWALL_CLIENT_ONLY` (low confidence, phrased as "check this"): paid status set from the checkout success page in the browser, or paid features gated only in client components |

- **Where they run:** all of these run inside the Launch Check deep scan. They are read only and produce code findings that flow into the one prompt and Check my fix.
- **Corpus:** each gets a vulnerable and a safe fixture, and the corpus gates releases.

## 7. Open questions (answered 2026-11-16, see the Approved section)
1. Use Opengrep to run our own rules (recommended), or keep the native TypeScript rules only?
2. OK to show credit lines ("Vulnerability data: GitHub Advisory Database, CC-BY 4.0") in the app and PDF?
3. Nuclei on the **free** scan: a tiny passive set, or Launch Check only (safest)?
4. TruffleHog and Trail of Bits rules: leave out, or get a lawyer's view?
5. Lovable Cloud fallback (GitHub repo + migrations as proof): still wanted? It fits this read-based direction.
6. gitleaks is "feature complete": stay on it, or evaluate its successor later (license to check)?

## Verification
- **Report:** check it against the sources above; the license claims come from files read today.
- **When the build is approved later:** each tool gets fixture tests (vulnerable + safe). The precision corpus (`npm test` + `npm run gate` in the scanner) and all backend tests and gates must stay green. The worker image builds with pinned SHA256s.
