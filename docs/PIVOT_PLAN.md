# Veilguard pivot: "Verified"

> **SUPERSEDED (2026-11-15) by `docs/LAUNCH_CHECK_PLAN.md`.** Veilguard is moving to "Launch Check" (we try to break in, then fix it). Phase 1 below was built and is parked, unmerged, on the `feat/verified` branches. Do not build further from this plan.

## Context
Veilguard sells a scan and an A to F grade. Detection is now a commodity: platforms bundle it, and about ten clones sell it for $5 to $49. Distribution has been hard because nothing in the product spreads on its own. The new direction is to sell a **verified outcome**: Veilguard proves the app passes a stated set of checks and gives the owner a **public verification page and a live badge** they can show customers. Agencies and freelancers are the first paying segment.

Decisions taken with you:
- **Build Phase 1 only now**, then sell by hand. Phases 2 to 5 are planned below but get built only after the first sales.
- **Billing:** $99 one-time per app for Verified, plus ONE account-level subscription for upkeep. Today's Guard subscription is reused; a 10-app Agency plan comes later. No per-app subscriptions.
- **Fix PRs (later):** a separate opt-in "Veilguard Fix" GitHub App. The current app stays read-only.
- **No real paying Guard subscribers yet,** so migration is simple.

When you approve, the first step writes this plan (plus the open questions) to `veilguard-backend/docs/PIVOT_PLAN.md`. Phase 1 is then built on `feat/verified` branches in the backend and frontend. I stop after Phase 1 with a summary, manual test steps and anything I was unsure about.

## What the code tells us (constraints that shape the design)
- **The app registry is client-owned.** It lives in `users/{uid}.apps[]` (`RegistryApp` in `shared/src/types.ts`, `AppRecord` in `src/lib/scans.ts`), and clients write it. So verification status **cannot live there**. It needs server-only collections that follow the `monitorRuns` pattern: owner can read, nobody can write from a client.
- **Linking a scan to an app already exists.** `appKeysOf(scan)` in `shared/src/dismissals.ts` maps a scan to `app:` / `host:` / `repo:` keys. Reuse it to find the latest scan for each part of an app (the URL part and the repo part).
- **There's a hook after each scan finishes.** `worker/src/runScan.ts:183` calls `recordMonitoringResult(scanId)` and never throws. Verification gets refreshed at the same point, the same way.
- **There's a daily scheduler.** `functions/src/runSchedules.ts` runs from Cloud Scheduler behind a secret. Add a verification sweep there for time-based expiry and warning emails.
- **The Polar webhook ignores one-time orders today.** `functions/src/polarWebhook.ts` acts only on `subscription.*` events. It already dedupes deliveries through `billingEvents`, so adding `order.paid` handling is small.
- **The site is a static export** (`next.config.ts` has `output: 'export'`). There are no runtime dynamic routes, so `/verified/[slug]` becomes one static page plus a Firebase Hosting rewrite, and it fetches its data from the API.
- **Dismissals can be used to game verification.** An owner could mark a real critical issue as a false positive and get verified. Dismissed critical/high findings must still block verification until you approve them.
- **SSRF protection already exists.** `guardPublicTarget` in `functions/src/target-guard.ts` must guard every ownership-proof fetch.
- **GitHub App permissions apply to every install of that app.** That's why fix PRs need a second app.

## Phase 1 changes you approved (these override anything below)
1. **Grace period.** When a verified app gets a new blocking finding, the owner is emailed at once. The internal status becomes `issues_found` immediately, but the PUBLIC badge and page keep showing the last tested state for `VERIFICATION_GRACE_HOURS` (config, default 72). After that they change. Publicly the wording is never "issues found"; it's always **"Not currently verified"**.
2. **Scope label.** The public page and the API response state which lenses were tested: `outside` (URL scan only) or `outside + code + database` (whichever apply). A URL scan alone is enough to be verified.
3. **Refunds.** Handle Polar's `order.refunded` event for the Verified product. A full refund revokes the entitlement, idempotently by orderId. A partial refund is logged and ignored.
4. **Ownership recheck.** The daily sweep re-checks the ownership proof. The first failure warns the owner by email. Two failures in a row → lapse to `unverified`.
5. **Included period is 90 days** (`VERIFIED_INCLUDED_DAYS`, config, default 90). The checkout step says clearly that after 90 days the badge stays live only with the Guard plan.
6. **Indexing.** The public page is indexable only while its status is `verified`. Every other state sends `noindex`: a robots meta tag set client-side, and the public API returns an `indexable` flag. The badge SVG endpoint also sends `X-Robots-Tag: noindex`.

Open questions 1 to 5 are all approved as the defaults, with item 2 (scope label) and item 6 (noindex rule) above applying. Each change gets its own tests: grace window before and after, scope label for URL-only and URL+repo apps, refund revoke and replay, ownership recheck (one failure warns, two lapse), the 90-day config, and noindex for each status.

## Phase 1: Veilguard Verified (build now, about 1.5 to 2 weeks)

### Data model (all server-written; clients read their own docs only)
- **`verifications/{uid}__{appId}`**
  - `uid`, `appId`, `slug`
  - `status`: `unverified | issues_found | verified | expired`
  - `ownership`: `{ method: 'dns'|'meta'|'wellknown'|'github', subject: host|repo, verifiedAt }`
  - `ownershipToken`, `lastScanIds` (one per lens), `lastTestedAt`, `verifiedAt`
  - `entitlement`: `{ source: 'polar'|'manual'|'comp', orderId?, grantedAt, includedUntil }`
  - `blocking`: an integer count only, never the findings themselves
  - `checks`: plain-English list
  - `lapseWarnedAt`, `public: boolean`
- **`verificationSlugs/{slug}`** maps to `{ uid, appId }`. It's a server-only lookup for public endpoints.
- Firestore rules:
  - `verifications`: owner can `get` and `list`; clients can't write.
  - `verificationSlugs`: deny everything.
  - Public data is served **only through the API**, never through public Firestore reads.

### State machine
New file `shared/src/verification.ts`. It holds a pure `computeVerification(input)` (unit-tested in isolation) plus `refreshVerificationForScan(scanId)` and `sweepVerifications(now)`.
1. No proof of ownership, or no entitlement → `unverified`.
2. Otherwise, take the latest finished scan for **each lens the app has**: the URL scan if the app has a URL, and the deep scan if it has a connected repo. If either has a **blocking** finding → `issues_found`. A blocking finding is:
   - severity critical or high
   - confidence high or medium
   - not "good to have" (uses `isGoodToHave` from `shared/src/goodToHave.ts`)
   - not dismissed with your approval. Dismissals you haven't approved still block.
3. Otherwise → `expired` if either of these is true:
   - no successful scan in 30 days
   - `entitlement.includedUntil` has passed AND the account has no active upkeep plan (`plan !== 'free'` or `comp`)
4. Otherwise → `verified`.

### Ownership proof
New file `functions/src/verificationOwnership.ts`.
- **`POST /verification/ownership/begin { appId }`** returns a token and three plain-English options:
  - a DNS TXT record on the host or on `_veilguard.<host>`
  - a `<meta name="veilguard-verification">` tag
  - a `/.well-known/veilguard.txt` file
  - The meta tag is the one that works for `*.lovable.app` subdomains.
- **`POST /verification/ownership/check { appId }`**
  - DNS: `dns.promises.resolveTxt`.
  - HTTP: fetch with `guardPublicTarget`, a short timeout and a size cap.
  - Repo-only apps: a GitHub connection where `installationHasRepo(installationId, app.githubRepo)` is true (in `shared/src/github-app.ts`) counts as proof.
  - An app with a URL always needs proof for the domain, because its host is shown on the public page.

### Entitlement ($99 one-time)
- `POST /createVerifiedCheckout { appId }`.
  - Reuses the `polar()` client and the `createGuardCheckout` pattern in `shared/src/polar.ts`.
  - Product id comes from config (`VERIFIED_PRODUCT_IDS`).
  - Checkout metadata carries `{ uid, appId }`.
- In `polarWebhook.ts`, handle `order.paid` for the Verified product.
  - Write `entitlement` with `includedUntil = paidAt + VERIFIED_INCLUDED_DAYS` (default 90).
  - Idempotent by `orderId`, on top of the existing `billingEvents` delivery dedupe.
  - The webhook stays the only automated path that grants an entitlement.
- **`scripts/grant-verified.ts <uid> <appId>`** is a manual grant for by-hand sales. It's the same idea as the comp allowlist: run from your machine with admin credentials, never exposed as an endpoint.
- **`scripts/approve-dismissal.ts`** approves a reviewed false positive so it stops blocking verification.

### Public page and badge
- **`GET /public/verification/:slug`** (no auth, rate-limited) returns only:
  - app name, host or repo display name, status, last tested date, the checks list, and verified since
  - never findings, locations, code or counts of open issues
- **`GET /badge/:slug.svg`**
  - The SVG is generated as a string, with no new dependency.
  - Its states are: `Tested by Veilguard · <date>`, `Verification expired`, or `Not verified`.
  - `Cache-Control: max-age=300` so a lapse shows within minutes.
- Frontend:
  - **`src/app/(marketing)/verified/page.tsx`** is a static client page that reads the slug from `location.pathname` and calls the public endpoint.
  - In `firebase.json`, rewrite `/verified/**` → `/verified.html`.
  - The page has a "What this means / what it doesn't mean" section.
- Embed snippet: `<a href="https://veilguard.dev/verified/<slug>"><img src="https://api.veilguard.dev/badge/<slug>.svg" alt="Tested by Veilguard"></a>`.

### Lapse and emails
- `refreshVerificationForScan` runs right after `recordMonitoringResult` in `worker/src/runScan.ts` (and the deep and upload paths), wrapped in try/catch.
- `sweepVerifications` runs from `handleRunSchedules`. It handles:
  - 30-day staleness
  - the end of `includedUntil`
  - a warning email 7 days before expiry
  - an email when verification lapses
- New React Email templates live with `shared/src/emails/Transactional.tsx`, with senders in `shared/src/emails/senders.tsx`.
- Verified apps get weekly monitoring by default while the account has an upkeep plan, so the status stays fresh. This reuses `enqueueMonitorScan`.

### Signed-in app (frontend)
- **A "Verified" card at the top of the app hub's Overview tab**, in `AppDetailScreen.tsx`.
  - It reads `verifications/{uid}__{appId}` live, using the Firestore subscribe pattern from `src/lib/scans.ts`.
  - It walks the user through three steps: **1. Prove it's yours. 2. Clear the blocking issues** (links to the Findings tab). **3. Turn on your badge.**
  - It has the checkout button, the embed snippet with a copy button, and a link to the public page.
- New API wrappers go in `src/lib/api.ts`.
- **Copy rules:**
  - Always "tested for these checks on this date". Never "secure", "safe" or "unhackable".
  - No em or en dashes (your no-dashes rule).
  - Calm tone, no jargon.
- No landing page rewrite in Phase 1. The free scan result gets one line: "Want a badge you can show customers? Get verified."

### Phase 1 tests
- **`test/verification.test.ts`**: the state machine (every transition), the dismissal-gaming case, and the multi-lens case.
- **Ownership:** mocked DNS and HTTP; SSRF targets refused.
- **Public endpoint and badge:** never leak findings; correct SVG for each status.
- **Firestore rules:** clients can't write `verifications` or read `verificationSlugs`, and no cross-user reads.
- **Polar `order.paid`:** idempotent, and other products ignored.
- **Sweep:** expiry and the warning email.
- **`test/verified-gate.ts`** (new, `npm run gate:verified`): a self-contained local target server (vuln-saas is left untouched because it has uncommitted work), in this order:
  1. ownership proven
  2. scan, status `issues_found`
  3. hole fixed in the fixture
  4. re-scan, status `verified`, badge says verified
  5. new hole added
  6. monitoring re-scan, status `issues_found`, badge flips
- All existing backend tests and the scanner precision corpus must stay green. The frontend must pass `npm run lint`, `npm test` and `npm run build`.

## Phases 2 to 5 (planned; built only after the first sales)
| Phase | What | Key reuse / new work | Size |
|---|---|---|---|
| 2. Fix PRs | Opt-in "Veilguard Fix" GitHub App (contents:write, pull_requests:write), stored as a separate encrypted secret | New worker job: clone, run a new `generatePatch` in `shared/src/claude-fix.ts` that returns whole-file edits for an allowlist of rules (headers, secret moved to env, webhook verification, RLS as a migration file in `supabase/migrations/`), open a branch `veilguard/fix-*` and a PR with a plain-English body, scan the PR branch (`createDeepScanDoc` gets a `githubRef`), then comment the result on the PR. Never merges, never pushes to the default branch, never writes to the user's database. Copy-paste fixes stay as the fallback | 2 to 3 wks |
| 3. Proof | Evidence on critical findings, only for apps with proven ownership | Extend the anonymous-read test in `supabase-api.ts` with an exact row count (count only), plus read-only checks that a leaked key is live. Store counts and redacted facts only | 1 wk |
| 4. Agency | Group apps by client, white-label handover PDF, one status view across apps | Client grouping and branding on client-owned docs (cosmetic only); a branding option for the `scanReport.ts` PDF | 2 wks |
| 5. Pricing and positioning | Products driven by config: Free / Verified $99 once / Guard $19 a month (monitoring plus up to 3 live badges) / Agency $79 a month (10 apps) | Add an `agency` plan value (server-only, like `plan`), check badge limits, rewrite the landing page around "Get your app verified", add an `/agencies` page, a simpler app home, and feature flags for the heatmap, charts and ZIP upload. Monitoring options become push and weekly (the UI is already push-only) | 1 to 2 wks |

**Migration:** with no real subscribers, Guard keeps its current meaning and becomes the upkeep plan. Comp accounts are always entitled.

## Risks
- **Liability.** Wording is "tested for these checks on this date", and the public page lists what isn't covered. Add a terms update.
- **False positives blocking a paying customer.** The manual approval script and your review handle it in the by-hand phase.
- **Badge copied onto another site.** The badge always links to a page naming the verified host, so it can't vouch for a different site.
- **Cost.** Verification adds weekly monitoring scans for entitled apps. It's still capped by the existing monthly scan limit, and URL scans don't call Claude.

## Open questions (all answered 2026-11-15)
1. **Does Verified need a deep repo scan,** or is a URL scan enough? Default: **URL scan is enough**. A repo scan, when connected, must also pass.
2. **Can a dismissed critical/high count as cleared?** Default: **only after you approve it** with the script.
3. **After the included 90 days, does the badge need Guard to stay live?** **Yes**. Otherwise it shows "expired".
4. **Slug format.** Default: `<app-name>-<4 random chars>`, kept stable once created.
5. **Is the public page indexable by search engines?** **Only while verified**; every other state is noindex. The owner can switch the page off with `public: false`.

## Verification (how we'll know Phase 1 works)
- Backend: `npm run typecheck`, `npm test` (emulator suite including the new tests), and `npm run gate` (vuln-saas end to end).
- Scanner: `npm test` and `npm run gate` stay green. The scanner isn't changed in Phase 1.
- Frontend: `npm run lint`, `npm test`, `npm run build`. Then run locally against `npm run dev:all`, using the emulator recipe from my notes on local end-to-end testing:
  1. Scan vuln-saas through lvh.me.
  2. Prove ownership with the well-known file.
  3. Grant Verified with the script.
  4. Watch the card go `issues_found`, then fix, re-scan, `verified`.
  5. Open `/verified/<slug>`, embed the badge in a test HTML page, add a hole, and confirm the badge flips.
- Screenshots of the card, the public page and the badge in each state go in the Phase 1 summary.
