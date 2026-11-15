# Veilguard Launch Check: plan


> Status: approved 2026-11-15. Stage 1 in progress on `feat/launch-check-s1`. Supersedes `docs/PIVOT_PLAN.md` (Verified, parked on `feat/verified`) and `docs/LAUNCH_CHECK_SERVICE_PLAN.md` (parked on `feat/launch-check-a`).
## Context
This replaces the Verified badge plan and the done-for-you "Launch Check + Fix" service plan.

**The pitch:** "Before you launch, let us try to break in."
- Veilguard attacks an AI-built app (Supabase or Firebase) the way a hacker would.
- It shows proof of what it got into, gives ONE prompt to fix it, and confirms the fix worked.
- Veilguard never changes the customer's app, code or database.

**The customer is non-technical.** Every step they take is one click, one paste, or a simple form.

**Offers:**
- Free scan: unchanged, it's the hook.
- **Launch Check: $39 one time per app.** Price and product id come from config. It includes the attack tests, proof, one fix prompt, unlimited rechecks for 30 days, and a launch report.
- No subscription for new users.

**Decisions taken with you:**
- **Connect, then pay.** A one-click connect and a "we can test this app" check run before checkout, so nobody pays for an app we can't test.
- **All clear** means every attack fails AND no critical or high code issue is left.
- **Firebase apps:** the connected GitHub repo is the proof. Attack 1 counts the Firestore documents a stranger can read, using Firestore's built-in count, never reading the documents.
- **vuln-saas is a separate dummy app, not part of Veilguard.** It stays untouched. The vulnerable and fixed fixtures for each attack test live in `veilguard-backend/test-fixtures/` instead.

## Stage 1 changes you approved (these override anything below)
1. **Empty tables are not "safe".**
   - Attack 1 combines the live count with the access-rule analysis from the schema. That reuses the scanner's Supabase RLS analyzer: RLS off, or a policy that lets `anon`/`public` select.
   - A table the rules leave open is reported even at count 0: "This table is open to strangers. It is empty now, but anything saved here will be readable."
   - Firebase uses the same idea, from `firestore.rules` (a read allowed without auth).
   - Fixtures + tests cover three cases: open and empty, open with rows, and locked.
2. **Public by choice.**
   - Before the prompt is generated, the Launch page lists each open table/collection and asks: "Should anyone on the internet be able to see this?"
   - It defaults to **No** when columns look personal (email, phone, address, payment, card, token, password, secret; Firebase: field names found in code).
   - The choice is stored server-side in `launchChecks/{id}.publicByChoice: { [table]: { public: boolean, at } }` via `POST /launch/public { appId, table, isPublic }`.
   - Tables marked public are excluded from the prompt and from the all-clear check, and are listed in the report as "public by choice".
   - The prompt is generated (or regenerated) only after every open table has an answer.
3. **False alarms.**
   - The owner can mark a CODE finding "not a problem" with the existing dismissal (`POST /findings/dismiss`).
   - It stops blocking all clear, and the report lists it as "marked not a problem by the owner".
   - Attack findings can't be dismissed; the "public by choice" answer covers those.
4. **Honest copy.** Landing, Launch page and report describe only what runs in Stage 1: the "stranger reads your database" test plus the code checks. No mention of three attacks until Stage 2 ships.
5. **Lovable managed backends:**
   - First, research whether apps on Lovable's built-in backend (Lovable Cloud) can connect through Supabase OAuth, and **report the findings before building this part.**
   - If they can't, the planned fallback is:
     - accept a connected GitHub repo as proof for Supabase apps when the repo's Supabase project ref matches the live app
     - take the table list from the repo's `supabase/migrations`
   - Everything else in Stage 1 proceeds while that answer is pending.

Open questions: all four defaults accepted (5 rechecks/day, 14-day refund unless the report was issued, Polar sandbox first, pick one tool when several).

## Execution order once approved
1. **Park** the old work:
   - Move the uncommitted service plan on `feat/launch-check-a` to `docs/LAUNCH_CHECK_SERVICE_PLAN.md`, mark it superseded, and commit it there.
   - `feat/verified` is already parked. Its `PIVOT_PLAN.md` is already marked superseded.
   - Nothing is merged or deleted.
2. **New branches** `feat/launch-check-s1` in backend and frontend:
   - Cut from `feat/headers-good-to-have` (backend) and `feat/landing-motion` (frontend), as before.
   - Write this plan to `veilguard-backend/docs/LAUNCH_CHECK_PLAN.md`.
3. **Build Stage 1** in small commits.
4. **Stop** with a summary, manual test steps, and anything I was unsure about.

---

## 1. What is reusable as is

| Piece | Where | Verdict |
|---|---|---|
| **Anonymous read probe** | `shared/src/supabase-api.ts` `probeAnonReadableTables`; engine rule `DATABASE_SUPABASE_RLS_OPEN_LIVE` (`veilguard-scanner/src/rules/database/rls-open-probe.ts`) | **Extend, not as is.** It guesses 8 to 12 table names and downloads one row. Change it to: the real table list from `fetchSchemaSql`, then `HEAD` + `Prefer: count=exact` + `Range: 0-0` with the public anon key. The `Content-Range` header gives the exact count a stranger can read, and no row content is transferred. The mock path (fixture SQL) gains per-table row counts. |
| **Deep scans** (repo + Supabase + URL in one scan, live progress, workspace always wiped) | `functions/src/createDeepScan.ts`, `worker/src/deepScan.ts`, `worker/src/runScan.ts` | **Reuse as is.** A Launch Check run is a deep scan tagged `origin: 'launch'`. The paid gate is widened (below). |
| **Live progress streaming** | `scans/{id}.progress` + `subscribeScan` in `src/lib/scans.ts` | **As is.** |
| **Per-finding fixes + `allFixesPrompt`** | `functions/src/allFixesPrompt.ts` `composeFallback` | **Reuse the gathering + worst-first sort.** The prompt text itself is replaced by a tool-specific "change nothing else" prompt. The deterministic version stays as the fallback. |
| **Claude tailored fixes** | `shared/src/claude-fix.ts`: `generateFix`, the fix cache, `generateCombinedPrompt` (currently unused) | **Reuse:** the per-finding tailoring on the FIRST run only, plus an adapted `generateCombinedPrompt` (tool name, "only change what's listed, keep every feature working", manual items excluded). |
| **Rescans + diffing** | `findingId` comparison in `recordMonitoringResult` (`shared/src/monitor.ts`) | **Reuse the diff logic** for "Fixed / Not yet". |
| **PDF report** | `functions/src/scanReport.ts` `buildScanReport` + pdfkit layout | **Reuse the layout helpers.** New "launch report" model. |
| **Polar webhook** | `functions/src/polarWebhook.ts`: signature + delivery dedupe | **As is**, plus the one-time order handler already written on the parked `feat/verified` (`handleVerifiedOrder`: order.paid / order.refunded, full vs partial refund, refund-before-paid memory). It's **ported** and renamed for Launch Check. |
| **Connections** (GitHub App read-only, Supabase OAuth read-only, encrypted tokens, mock fixtures) | `functions/src/oauth.ts`, `connect.ts`, `shared/src/github-app.ts` | **Reuse.** The paid gate (`requirePaid`) is relaxed for the connect step (below). |
| **Onboarding "built with"** | `users/{uid}.onboarding.builtWith` (`saveOnboarding` in `src/lib/scans.ts`) | **As is**, for the prompt's tool. |
| From parked `feat/verified` | `upsertApp` undefined-field fix, the `ensureId` save-app-first pattern, the doc-id-prefix rule for live listeners, gate safety (blank Resend key), checkout helper + `safeNext` export | **Port** each one as a small commit. |

---

## 2. Data model (server-written only; clients can never write these)

**`launchChecks/{uid}__{appId}`**: the entitlement and state for one app.
- Identity:
  - `uid`, `appId`, `appName`, `appUrl`
  - `backend: 'supabase' | 'firebase'`
  - `connections`: a snapshot, e.g. `{ supabaseRef?, githubRepo? }`
- Eligibility, written by `/launch/prepare`:
  - `eligible: boolean`
  - `ineligibleReason?: 'no_backend' | 'firebase_needs_github' | 'project_mismatch' | 'not_connected'`
- Entitlement, written ONLY by the webhook or the grant script:
  - `entitlement: { status: 'active' | 'refunded', source: 'polar' | 'manual', orderId?, purchasedAt, recheckUntil }`, where `recheckUntil = purchasedAt + 30 days`
  - `refundedOrderIds[]`
- `consentId`
- `tool`: from onboarding `builtWith`, or picked on the page when it's missing or has more than one answer
- Runs:
  - `firstRunScanId`, `lastRunScanId`, `runs: number`
  - `runsByDay: { date, count }` for the daily limit
- `allClearAt?`: set when a run is all clear, which unlocks the report
- `createdAt`, `updatedAt`

**`launchChecks/{id}/runs/{scanId}`**: the result of one run, written by the worker.
- `kind: 'first' | 'recheck'`
- `proofs`: an array of `{ key, sentence, count?, table? }`, e.g. "A stranger could read 1,240 records from your orders table." Counts only.
- `prompt`: the one tool-specific fix prompt. Generated text, never stored code.
- `manualSteps`: an array of `{ title, steps[] }`, for things like rotating a key.
- `status`: an array of `{ key, title, state: 'fixed' | 'not_yet' | 'new', followUpPrompt? }`. Only on rechecks.
- `allClear: boolean`
- `testedAt`

**`consents/{id}`**: append-only.
- `uid`, `appId`, `textVersion`, `textHash`
- `ownsApp: true`, `authorizeTesting: true`
- `connections` (a snapshot)
- `at` (server time)

**Rules:**
- `launchChecks` `get` is keyed on the doc id prefix `{uid}__`, so live listeners work before the doc exists.
- `list`: only where `uid == auth.uid`.
- `runs` and `consents`: owner read only.
- No client writes anywhere.

**Rule 1 check:** a single `canAttack(uid, appId)`.
- It requires:
  - an active entitlement
  - inside the window (rechecks only; the first run is always allowed while active)
  - stored consent
  - a live connection that matches the app
- Every run path calls it, and the worker calls it again before probing.

**Proof the connection matches the app:**
- **Supabase:** the connected project ref must equal the ref in the Supabase URL the live app ships. A free scan of the URL already discovers it.
- **Firebase:** the Firebase `projectId` in the connected repo's config must equal the `projectId` the live app ships.
- A mismatch means `ineligible: project_mismatch`.

---

## 3. Endpoints (auth required unless noted)

| Endpoint | Purpose |
|---|---|
| `POST /launch/prepare { appId }` | After connect: works out backend + eligibility (connection matches the app). Creates or updates the `launchChecks` doc. No attack runs. |
| `POST /launch/consent { appId, ownsApp, authorizeTesting, textVersion }` | Stores the consent. Needs `eligible`. |
| `POST /launch/checkout { appId, next? }` | Polar one-time checkout. Allowed only when eligible + consent is stored. Metadata `{ uid, appId, kind: 'launch' }`. Never grants anything. |
| `POST /launch/tool { appId, tool }` | Sets or changes the tool used for the prompt. |
| `POST /launch/run { appId }` | First run or "Check my fix". Calls `canAttack`, then the daily limit (`LAUNCH_RECHECKS_PER_DAY`, default 5). Creates a deep scan `origin: 'launch'` with the connected sources + URL and enqueues it. Returns `scanId` for live progress. |
| `POST /launch/report { appId }` | PDF, only when `allClearAt` is set. In-app page reads the same data. |
| `POST /polarWebhook` (existing, signed) | `order.paid` (Launch product): grants the entitlement, idempotent by order id. `order.refunded` (full): sets `refunded`. Partial: logged only. |
| Gate change | `requirePaid` → `requirePaidOrLaunch` for connect and OAuth-begin (anyone signed in may connect for an eligibility check) and for deep scans with `origin: 'launch'` only. Fixes for that app's launch runs are readable by the owner. Guard-only features stay Guard-only. |

**Worker, after a `launch` scan finishes** (`shared/src/launch.ts` `buildLaunchResult(scanId)`, called next to `recordMonitoringResult`, never throws):
1. **Proofs** from the attack findings (`ATTACK_STRANGER_READ` with counts).
2. **Code findings** from the same deep scan: critical/high/medium only, excluding "good to have".
3. **Manual steps:**
   - Rule-id templates turn "only you can do this" findings into numbered steps.
   - Example: a leaked Stripe/Supabase/OpenAI key becomes "1. Open Stripe… 2. Roll the key… 3. Paste the new key into your host's settings".
   - These items are left out of the prompt, which only says "a new key will be added separately".
4. **One prompt**, first run only:
   - It's a Claude Haiku call using `generateCombinedPrompt`, adapted with the tool name.
   - It's ordered worst first, with a "change nothing else, keep every existing feature working" instruction.
   - The deterministic fallback is used if Claude is unavailable.
5. **Rechecks:**
   - Diff against the previous run by finding id, marking each problem `fixed`, `not_yet` or `new`.
   - A `not_yet` problem gets a short follow-up prompt: a cheap Claude call (cached), falling back to a template.
   - Rechecks skip per-finding AI tailoring.
6. **All clear** = zero successful attacks and no critical/high code findings left. It sets `allClearAt` and emails "All break in attempts failed".

**Script:** `scripts/launch-grant.ts <uid> <appId>` grants one by hand (`source: 'manual'`).

---

## 4. Attack test 1: a stranger reads the database (Stage 1)

**Supabase:**
1. Table and view list from `fetchSchemaSql` (Management API, read-only).
2. Per table: `HEAD /rest/v1/<t>?select=*` with the anon key, `Prefer: count=exact`, `Range: 0-0`, a 6s timeout, at most 1 request per table, capped at 60 tables.
3. On a timeout, retry once with `count=estimated` and label the count "about".
4. A table with a count above 0 → finding `ATTACK_STRANGER_READ` (critical), evidence `{ table, count }`.
5. **Also:** whether public storage buckets list files. That's a count too. It runs only if cheap, otherwise it waits for Stage 2.

**Firebase:**
1. Collection names from the connected repo: code references and `firestore.rules`.
2. Per collection, unauthenticated: Firestore REST `runAggregationQuery` with `count()`, using the public `apiKey` + `projectId` the app ships. Same caps.
3. A readable collection → the same finding type.
4. It never runs a document `get`.

**Mock mode for tests:** fixture SQL / rules carry `-- veilguard-fixture rows: N`, so counts are deterministic.

---

## 5. Pages (frontend)

**Results page (`ResultsScreen.tsx`)**
- After the free result: "Want us to try breaking in for real?"
- One line on what's included, the $39 price, and a "Start my Launch Check" button.
- Anonymous visitors: the button goes through the existing one-click sign-up, which claims the scan, then lands on the Launch page.

**Launch page `/launch?app=<key>`.** One page, the steps unlock in order:
1. **Connect:**
   - Supabase or GitHub buttons, using the existing connect flow and suggesting the right one from the detected backend.
   - After connecting: "We can test this app" or a plain reason why not.
2. **Consent + pay:**
   - The checkbox: "I own this app and I authorise Veilguard to try to break into it to test it."
   - Then the $39 checkout.
   - Returning from Polar shows "Payment received" when the webhook lands (live listener).
3. **Attack:**
   - A "Start the attack" button.
   - Live progress with the same stream and copy style as scans.
4. **Proof:** each successful break-in as one sentence with its count. If nothing gets in: "We could not get in through any of these tests."
5. **Fix:**
   - Tool chip: "Written for Lovable", changeable.
   - ONE prompt with a copy button.
   - "Only you can do this" numbered steps underneath.
6. **Check my fix:**
   - A reminder: "Publish or deploy your change first".
   - The button.
   - Each problem shows "Fixed" or "Not yet" with its short follow-up prompt.
   - Rechecks left today, and days left in the 30-day window.
7. **Launch report:**
   - When all clear: "All break in attempts failed. Tested on <date>", a list of what was tested, and a PDF download.
   - In-app page at `/launch/report?app=<key>`.

**Sidebar and app hub:** a "Launch Check" entry per app.

**Landing:**
- Hero: "Before you launch, let us try to break in."
- Three steps: Scan free, We try to break in, Paste one prompt and check.
- Pricing: Free / $39.
- FAQ updates.
- The free scan box stays the main action.

**Feature flags (`src/lib/flags.ts`):**
- Set from `NEXT_PUBLIC_FLAGS`, all off by default.
- Flags: `dashboardCharts`, `heatmap`, `progressHero`, `monitoring`, `alertsInbox`, `zipUpload`, `guardPlan` (including upgrade prompts and Guard pricing).
- Existing Guard and comp accounts still see their features.
- Nothing is deleted.

**Copy rules everywhere:** plain English, calm, no dashes, never "secure", "safe" or "unhackable". Always "tested on <date>".

---

## 6. Apps on Firebase, or with no connectable backend

| App | What happens |
|---|---|
| Supabase | Connect Supabase (required; it's the proof and attack 1). GitHub is optional and adds the code findings. |
| Firebase | Connect GitHub (required; the repo's `projectId` must match the live app). Attack 1 uses the Firestore count. |
| Firebase without its code on GitHub, other backends, or no backend detected | Not eligible, so **no checkout is offered.** A plain message: "Launch Check works with apps on Supabase, or on Firebase with your code on GitHub. Your free scan results still apply." We collect "tell me when it works with my app" interest in the existing feedback store. |

---

## 7. Cost per Launch Check (estimates)

| Item | Typical | Worst case |
|---|---|---|
| Polar fee (4% + $0.40) | $1.96 | $1.96 |
| Cloud Run worker: first run + about 5 rechecks, 1 to 3 min each | about $0.05 | 5/day × 30 days ≈ $1.50 |
| Claude Haiku: per-finding tailoring (≤8, cached) + 1 combined prompt + follow-ups | about $0.08 | about $0.60 |
| Firestore, Resend, customer's Supabase/Firestore reads (counts only) | negligible | negligible |
| **Total** | **about $2.10** (margin ≈ $36.90) | **about $4.10** |

**Daily limit:** `LAUNCH_RECHECKS_PER_DAY` (default 5).

---

## 8. Tests (Stage 1)

**Webhook:**
- `order.paid` grants once (a replay is a duplicate)
- an unknown product is ignored
- a missing uid/appId is ignored
- a full refund sets refunded, and a refund that arrives before "paid" blocks the grant
- a partial refund is ignored
- checkout never grants

**Eligibility and consent:**
- Supabase ref match and mismatch
- Firebase projectId match, mismatch, and no GitHub
- consent is required before checkout
- the consent record is stored with a timestamp and text version

**Rule 1:** `/launch/run` refuses without:
- an entitlement
- consent
- a connection
- the app match

It also refuses when refunded, or (for rechecks) after the window. The worker re-checks and refuses too.

**Recheck loop:**
- the daily limit
- `fixed` / `not_yet` / `new` diffing
- follow-ups only for `not_yet`
- all clear sets `allClearAt` and enables the report

**Attack 1 (mock):**
- exact counts from fixtures
- the estimated fallback
- table cap honoured
- no row content is ever in a finding, run doc or log

**Prompt:**
- it names the tool
- it contains the "change nothing else" line
- it excludes manual items
- manual steps exist for leaked-key rules
- the deterministic fallback works when Claude is off

**Rules:**
- clients cannot create or update `launchChecks`, `runs` or `consents`
- no cross-user reads
- an owner's listener works before the doc exists

**End-to-end gate `npm run gate:launch`** (Resend blanked, console transport). Fixtures: `test-fixtures/launch-app/{vulnerable,fixed}`.
1. eligible
2. consent
3. grant
4. attack succeeds (counts)
5. the fixture is switched to fixed
6. recheck shows Fixed
7. all clear + report PDF generated

**Frontend:**
- flags parsing
- a copy check (no em/en dashes, no forbidden words) over launch, results and landing copy
- lint, test and build

**Existing:** all backend tests, the gates and the scanner precision corpus stay green. The 3 tests that already failed (`email.test`, `supabase-connect.test`) and gate B/H stay noted, not fixed here.

---

## 9. Risks
- **Big tables:** `count=exact` can be slow. Mitigated by a 6s timeout, the estimated fallback, one request per table and a table cap.
- **Wrong project:** the connect flow takes the user's FIRST Supabase project. A ref mismatch is caught by eligibility, but users with several projects need a picker (small addition in Stage 1).
- **Claude prompt quality:** it may suggest changes beyond the findings. Mitigated by the "change nothing else" instruction, the deterministic fallback, and rechecks that show the truth.
- **Legal:** consent wording and a terms update are needed before charging. You (or a lawyer) approve the final text.
- **Firestore count queries** are billed to the customer at a tiny read cost. Caps keep it to a few reads.
- **Unmerged base branches** (as before).

## 10. Open questions (my default in bold; I proceed with these unless you say otherwise)
1. Recheck daily limit: **5 per app per day**?
2. Refund policy for Launch Check: **14 days, unless the launch report was already issued**?
3. Stripe test-mode Polar products for testing: **sandbox first**, production product ids set by you before launch.
4. Multi-select "built with": **ask the user to pick one on the Launch page**.

## Verification
- **Backend:** `npm run typecheck`, `npm test`, `npm run gate`, `npm run gate:launch` (all with `RESEND_API_KEY=` blank).
- **Scanner:** `npm test` + `npm run gate`, since the probe rule changes.
- **Frontend:** `npm run lint`, `npm test`, `npm run build`, then the browser walk-through on emulators (launch configs already exist), with mock Supabase:
  1. free scan
  2. connect
  3. eligible
  4. consent
  5. grant via script (Polar off locally)
  6. attack with live progress
  7. proof sentence
  8. prompt and manual steps
  9. switch fixture to fixed
  10. check my fix → Fixed
  11. report page + PDF
  12. phone width check
