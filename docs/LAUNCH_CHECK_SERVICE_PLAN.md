# Veilguard Launch Check: plan

> **SUPERSEDED (2026-11-15) by `docs/LAUNCH_CHECK_PLAN.md` on `feat/launch-check-s1`.** This was the done-for-you "Launch Check + Fix" service plan. It was never built; this branch is parked.

## What Veilguard is now
**"Launch Check": we try to break into your app before hackers do, then we fix what we find.** It's a service with software behind it, for non-technical founders who build with AI tools. They never read code, add tags, or paste prompts. Every step we ask of them is one click or a simple form.

| Offer | Price (from config) | What they get |
|---|---|---|
| Free scan | $0 | Paste a link, see the grade and the worst problem. Unchanged; it's the hook. |
| Launch Check | $49 once per app | We run real attack tests and show proof of what we got into. |
| Launch Check + Fix | $149 once per app | The attack tests, plus we fix everything, plus a before and after report. |

There's no subscription for new users. Existing Guard subscribers keep working.

---

## 1. What's worth reusing

### From the parked `feat/verified` branches (port by hand, don't merge the branch)
| Piece | Where | Use in Launch Check |
|---|---|---|
| One-time order handling in the Polar webhook (`order.paid` / `order.refunded`, product ids from config, uid + appId from checkout metadata, full vs partial refund, refund that arrives before "paid" is remembered) | `functions/src/polarWebhook.ts` (`handleVerifiedOrder`) | The core of order creation. Generalize "verified product" to "launch product → offer". |
| One-time checkout helper with metadata | `shared/src/polar.ts` (`createVerifiedCheckout`) | Becomes `createOrderCheckout(uid, email, offer, metadata, successUrl)`. |
| `safeNext` export (open-redirect guard for the success URL) | `functions/src/billing.ts` | As is. |
| Manual grant script pattern | `scripts/grant-verified.ts` | Becomes `scripts/order-grant.ts` for sales made by hand. |
| Shared route wiring used by the prod API and the dev server | `functions/src/verification.ts` (`registerVerificationRoutes`) | Same pattern for `registerOrderRoutes`. |
| Firestore rule keyed on the doc id prefix, so the owner's live listener works before the doc exists | `firestore.rules` | Same idea for the customer's live order page. |
| Email template + sender pattern; webhook signing helpers in tests | `shared/src/emails/Verification.tsx`, `test/verification.test.ts` | Order emails and webhook tests. |
| Gate scripts blank `RESEND_API_KEY` and force the console transport | `test/verified-gate.ts` | Required for every new gate (the dev server loads the real `.env`). |
| **Frontend fix:** `upsertApp` no longer writes `undefined` fields (that crashed saving an app) | `src/lib/scans.ts` | Port as its own small commit; it also fixes the monitoring toggle. |
| "Save a not-yet-saved app first" pattern | `src/components/app/VerifiedCard.tsx` (`ensureId`) | Checkout needs a registry app id. |

**Not reused:** DNS / meta / file ownership proof (the new rule is that a connected account is the proof), public verification page, badge, grace window, daily ownership sweep.

### From the current product (already on main line)
- **Connections:** GitHub App (read-only, one repo) and Supabase OAuth (read-only) with encrypted tokens. These give the one-click intake **and** the proof of ownership.
- **Anonymous read probe:** `probeAnonReadableTables` in `shared/src/supabase-api.ts`. It's the base of Stage B test 1. Today it only tries 8 guessed table names and reads one row; Stage B switches it to the real table list and a row **count** with no row content.
- **Scan pipeline + engine:** API, queue, worker, deep scan of repo + Supabase. The founder runs these for the customer from a script.
- **PDF report:** `functions/src/scanReport.ts` (`buildScanReport`). Becomes the "what we found" and "before and after" reports.
- **Claim flow:** `claimScan`, so the free anonymous scan follows the user into their account and onto the order.
- **Comp allowlist pattern** (`COMP_GUARD_EMAILS`): same shape for an `ADMIN_EMAILS` allowlist.
- **Gating gap to fix:** `connect.ts`, `oauth.ts` and `createDeepScan.ts` require the Guard plan (`requirePaid`). A Launch Check customer pays once and stays on the free plan, so these gates must also accept "has an active order".

---

## 2. Stage A: build now (target a few days)

Goal: you can sell and deliver Launch Checks by hand this week.

### 2.1 Data model (all server-written; firestore.rules deny every client write)
**`orders/{orderId}`** — `orderId` is the Polar order id, or `manual_<random>` for a sale made by hand.

| Field | Meaning |
|---|---|
| `uid`, `appId` | Owner and the registry app the order is for |
| `appName`, `appUrl` | Snapshot at purchase |
| `offer` | `'check'` or `'fix'` |
| `source` | `'polar'` or `'manual'` |
| `amount`, `currency` | |
| `fromScanId` | The free scan that led to the purchase, if any |
| `status` | `'paid' \| 'waiting_for_access' \| 'in_progress' \| 'delivered' \| 'refunded'` |
| `statusHistory` | `[{ status, at, note? }]`. `note` is customer-visible, plain English. |
| `access` | `{ github: boolean, supabase: boolean }`, recomputed on intake and on each status change |
| `consentId` | The consent record behind this order |
| `report` | `{ foundScanId?, beforeScanId?, afterScanId?, summary?, deliveredAt? }`. `summary` is your plain-English write-up, rendered into the PDF and the app. |
| `createdAt`, `updatedAt` | |

**`consents/{consentId}`** — append-only, one per intake submission.

| Field | Meaning |
|---|---|
| `uid`, `orderId`, `offer` | |
| `textVersion`, `textHash` | The exact consent text shown |
| `ownsApp: true`, `authorizeTesting: true` | |
| `authorizeChanges` | `true` for Fix; absent for Check |
| `connections` | Snapshot at the time of consent, e.g. `{ github: 'owner/repo', supabase: 'projectRef' }` |
| `at` | Server timestamp |

**Rules**
- `orders`: owner `get` (doc read) and `list` where `uid == auth.uid`.
- `consents`: owner `get` only.
- Clients can never write either.
- Status changes happen only through the webhook or the admin scripts.

**Status lifecycle**
| From | To | Trigger |
|---|---|---|
| (new) | `paid` | Webhook or manual grant |
| `paid` | `in_progress` | Intake submitted with consent and a connection that covers the offer |
| `paid` | `waiting_for_access` | Intake submitted but a needed connection is missing, or broke later |
| `waiting_for_access` | `in_progress` | The missing connection is added |
| `in_progress` | `delivered` | Admin script |
| any | `refunded` | Webhook or admin |

`refunded` is final. It blocks any further testing and any report delivery.

### 2.2 Backend endpoints

**Customer endpoints** (auth required)
| Endpoint | What it does |
|---|---|
| `POST /orders/checkout { offer, appId, fromScanId?, next? }` | One-time Polar checkout. Metadata carries `{ uid, appId, offer, fromScanId }`. Never grants anything itself. |
| `POST /orders/intake { orderId, ownsApp, authorizeTesting, authorizeChanges?, textVersion }` | Owner only, order not refunded. Validates the checkboxes for the offer, writes the consent, recomputes `access`, and moves the status as in the table above. |
| `POST /orders/report { orderId, kind: 'found' \| 'before_after' }` | Owner only, order `delivered`. Returns the PDF, generated on demand from the stored scan ids + summary, so no report files are stored. |

**Webhook:** `order.paid` for a launch product creates the order (idempotent by order id) and emails the customer and you. `order.refunded` (full refund) sets `refunded` (idempotent). A partial refund is logged only. The webhook stays the only automated way to create a paid order.

**Gate change:** `requirePaid` becomes `requirePaidOrOrder` for the connect, OAuth-begin and deep-scan paths only. Fixes, AI prompts and monitoring stay Guard-only.

**Emails** (Resend, plain English, no dashes)
- **To the customer:**
  - order received, with the next step (connect + consent)
  - status changed, with the plain note
  - report ready, with a link to the order page
  - refund confirmed
- **To you** (`ADMIN_NOTIFY_EMAIL`, default `info@veilguard.dev`): every new order and every status change, including the ones the customer triggers.

### 2.3 Admin tooling (Stage A = scripts with admin credentials; no admin web page yet)
| Script | What it does |
|---|---|
| `scripts/order-list.ts [--status in_progress]` | Table of orders: who, app, offer, status, age, access, consent. |
| `scripts/order-grant.ts <uid> <appId> <check\|fix> [--amount 49]` | Creates a `manual_*` order for a sale made by hand. |
| `scripts/order-scan.ts <orderId>` | Runs a deep scan for the customer with their own connections (repo + Supabase + URL), tagged to the order. Prints the scan id. Refuses unless the order has stored consent and a connection (rule 1). |
| `scripts/order-status.ts <orderId> <status> [--note "plain text"]` | Moves the status; emails the customer and you. |
| `scripts/order-deliver.ts <orderId> --found <scanId> [--before <scanId> --after <scanId>] --summary summary.md` | Attaches the report, sets `delivered`, emails the customer. |

A small admin page locked to `ADMIN_EMAILS` is a Stage A+ option if the scripts feel clumsy. I'd start with scripts.

### 2.4 Reports (reuse `scanReport.ts`)
- **"What we found":** your summary on top, then each finding from the scan.
  - For each finding, a plain title, what it means and where it is.
  - Proof is shown as counts and redacted facts only.
- **"Before and after":** both grades side by side, then a list of what was fixed (resolved findings) and what's still open.
  - The diff reuses the `findingId` comparison already in `monitor.ts`.
- **Wording:** "Tested on <date>". Never "secure".

### 2.5 Frontend
**Results page** (`ResultsScreen.tsx`): under the free result, two offer cards.
- **"Want us to try breaking in for real?"** Launch Check, $49, with a button.
- **"Want all of this fixed for you? Done in 48 hours. You don't touch anything."** Launch Check + Fix, $149, with a button.
- Anonymous visitor: the button goes through the existing one-click Google/GitHub sign-up (`/onboarding?scan=…&offer=check`). The scan is claimed, the app is saved, then checkout opens.
- Signed in: checkout opens right away.

**App hub:** the same two offers as a card on the Overview tab, for signed-in users.

**Order page** `/order?id=<orderId>` (live from Firestore):
1. A plain status line and "what happens next", with an expected date (48h from intake for Fix).
2. **Intake:**
   - "Connect Supabase" and "Connect GitHub" buttons, reusing the existing connect flow.
   - The consent checkbox(es):
     - Check: "I own this app and I authorise Veilguard to test it."
     - Fix: "…and to make changes to fix what it finds."
   - A Submit button.
3. Status timeline.
4. When delivered: the summary, plus "Download report" button(s).

**Sidebar:** "Your Launch Checks" appears only when the user has orders.

**Landing** (`src/app/(marketing)/page.tsx` + `Hero.tsx`, `Pricing.tsx`, `Faq.tsx`):
- New headline: "We try to break into your app before hackers do. Then we fix it."
- A three-step "How it works": Free scan, Launch Check, Fix.
- New pricing: Free / $49 / $149, with no subscription shown.
- The free scan box stays the main action.
- Monitoring and "three ways to scan" sections are hidden behind flags.

**Feature flags** (`src/lib/flags.ts`, from `NEXT_PUBLIC_FLAGS`, all **off** by default):
- Flags: `dashboardCharts`, `heatmap`, `progressHero`, `monitoring`, `alertsInbox`, `zipUpload`, `guardUpsell`.
- Nothing is deleted.
- **Existing Guard accounts:** see open question 4.

### 2.6 Stage A tests
- **Webhook:**
  - `order.paid` creates exactly one order per order id (replay → duplicate)
  - an unknown product is ignored
  - a missing uid/appId is ignored and logged
  - `order.refunded` sets refunded; a refund that arrives before "paid" is remembered and blocks creation
  - a partial refund is ignored
  - both offers map correctly from config
- **Intake:**
  - only the owner can submit
  - a refunded order is rejected
  - Fix without `authorizeChanges` is rejected
  - the consent is stored with a timestamp and the text version
  - the status moves to `in_progress` or `waiting_for_access` correctly
- **Rules:**
  - clients cannot create, update or delete `orders` or `consents`
  - no cross-user reads
  - owner reads work
- **Gate:** connect and deep scan work for a free-plan user with an active order, and stay locked for a refunded one.
- **Scripts:**
  - `order-scan` refuses without consent and a connection
  - `order-deliver` refuses a refunded order
  - status changes send both emails
- **Reports:** both PDFs render, and contain no code, secrets or row data.
- **Frontend:**
  - flags parsing unit test
  - a copy check that the offer and order screens contain no em or en dashes and none of "secure" or "unhackable"
- **Existing:** all existing backend tests, the gates and the scanner precision corpus stay green. The 3 tests that already fail (`email.test`, `supabase-connect.test`) and gate B/H (13 vs 12 criticals) are noted and left for a separate fix.

---

## 3. Stage B: plan now, build only on your go

Every test runs only through `order-scan` or a new `scripts/order-attack.ts <orderId>`, which first checks rule 1: a paid order that isn't refunded, a connected account, and stored consent. Proof is counts and redacted facts only. Every test is read-only or confined to Veilguard's own labelled test data, with a small fixed request budget (no load).

| # | Test | How | Proof stored |
|---|---|---|---|
| B1 | **A stranger reads the database** | Get the real table list from the schema (Management API, read-only). For each table, call the public API with the anon key using `HEAD` + `Prefer: count=exact`, so no rows are downloaded. Replaces today's guessed names and `select=*` read. | `{ table, rowsReadable: 1240 }` |
| B2 | **One user sees another user's data** | Sign up two accounts through the app's own public sign-up (`veilguard-test-<id>-a@…` / `-b@…`, clearly labelled). As A, insert one marked row into each user-owned table. As B, try to read it and try to update it. Afterwards, delete the marked rows and both test users. | `{ table, otherUserCouldRead: true, couldChange: false }` |
| B3 | **Paywall skip** | As a test account: try to set plan-like columns (`plan`, `is_paid`, `subscription_status`, `credits`…) on its OWN row; call paid-only endpoints/functions found in the code without paying; check whether payment webhooks accept unsigned events (reuses the existing rule). Every change is reverted, then deleted with the test account. Never touches Stripe and never creates charges. | `{ check, passed: false, detail: "a free account could set plan=pro on itself" }` |

**B2 and B3 notes**
- **Creating and removing the test users needs the project's service role or Auth admin access.** That is more than our read-only connection has. See open question 9.
- **Cleanup always runs**, in a `finally` block. A cleanup failure alerts you and is shown on the order.
- **Sign-up confirmation emails:** test addresses go to a Veilguard-owned catch-all, so they never land in a real inbox.

**vuln-saas:** each test gets a vulnerable case and a safe case, so the gates show both outcomes:

| Test | Vulnerable case | Safe case |
|---|---|---|
| B1 | open `orders` table | RLS on |
| B2 | owner check missing | owner check present |
| B3 | `plan` column writable by its owner | protected |

vuln-saas has your uncommitted changes, so see open question 8 before touching it.

**Later: automate the most common fix (outline only).** After about ten fixes by hand, most likely a one-click **"Lock my database"**:
1. Generate owner-scoped RLS policies from the schema.
2. Show a plain-English preview ("Only signed-in owners will see their own orders").
3. Apply them in one transaction through a write-scoped Supabase connection, saving the previous policies so **Undo** restores them exactly.
4. Re-run B1 and B2 to prove the lock worked.

---

## 4. Risks
- **The Fix offer needs write access we don't have.** The GitHub App and the Supabase OAuth app are read-only on purpose. Delivering fixes "without the customer touching anything" needs a write-capable connection (open question 1). This is the biggest decision.
- **Legal:**
  - Attack tests need clear authorisation: the consent text plus a terms update.
  - Consent proves intent but not ownership, so a connected account is required as proof. Please have someone review the consent wording.
- **Firebase apps:** there is no Firebase connection today, so Firebase-backed apps can't do intake (open question 3).
- **Lovable apps without GitHub sync:** Supabase is the only connection, so the Fix offer for their frontend code can't be delivered by PR.
- **The 48-hour promise is manual work.** The expected date is a config value, so you can change it without a deploy.
- **Base branches are unmerged.** Both Stage A branches start from `feat/headers-good-to-have` (backend) / `feat/landing-motion` (frontend), which aren't merged to main.

---

## 5. Open questions (my recommended default in **bold**)
1. **How do we change their app for the Fix offer?** **A second, opt-in "Veilguard Fix" GitHub App (contents + pull requests write) for code, and a second Supabase OAuth app with write scope for database rules. Both are one click at intake for Fix orders only.** Stage A delivers by hand through them: a PR for code, SQL applied with a saved copy for undo. Alternative: the customer invites you as a collaborator, which isn't one click.
2. **Must the customer sign in before checkout?** **Yes, one click Google/GitHub first**, so the order links to their account and app.
3. **Which connection does each offer require?** **Check: Supabase or GitHub (at least one). Fix: the write-capable version of what their app uses.** Firebase-only apps: **refund-safe "contact us" for now**, or add a Firebase connection later?
4. **Existing Guard users and the flags:** **flags hide features for free and new users; Guard and comp accounts still see monitoring, alerts and charts** until their subscription ends.
5. **Admin tooling:** **scripts only in Stage A**, a locked page later?
6. **Status meaning:** is the lifecycle in 2.1 right, specifically that a complete intake moves to `in_progress` automatically?
7. **Branch base:** **start from the current feature branch tips**, or merge `feat/headers-good-to-have` / `feat/landing-motion` (and earlier unmerged branches) to main first?
8. **vuln-saas has uncommitted changes of yours.** Can I commit them as they are before Stage B extends it?
9. **Stage B test users (B2, B3):** OK to request service role or Auth admin access at intake for Check orders? Or only run B1 + static checks unless they grant it?
10. **Refund policy:** keep the 14-day money-back for one-time orders, and should it end once the report is delivered?
11. **Consent wording:** I'll draft it. You (or a lawyer) approve the final text, which gets a `textVersion`.
