/**
 * Pivot Phase 1 — "Veilguard Verified": a per-app verification the owner can show
 * customers as a public page + live badge.
 *
 * Where things live (all SERVER-written; firestore.rules deny client writes):
 *  - verifications/{uid}__{appId}   owner-readable state (status, ownership, entitlement)
 *  - verificationSlugs/{slug}       { uid, appId } lookup for the public page/badge (server-only)
 *
 * The app registry (users/{uid}.apps[]) is client-owned, so nothing here is ever
 * stored on it. Public data is served only through the API (never public reads),
 * and never includes findings, locations, code or open-issue counts.
 *
 * Wording rule: Veilguard says an app was "tested for these checks on this date".
 * It never claims an app is secure. Publicly, a non-verified state always reads
 * "Not currently verified" (never "issues found").
 */
import { randomBytes } from 'node:crypto';
import { isGoodToHave } from './goodToHave.js';
import { getDb, getScan, getUser, listFindings, listUserScans } from './firestore.js';
import { appKeysOf } from './dismissals.js';
import { userApps } from './monitor.js';
import { config } from './config.js';
import {
  sendVerificationIssues,
  sendVerificationLapsed,
} from './emails/senders.js';
import type { RegistryApp, ScanDoc, UserDoc } from './types.js';

/* -------------------------------------------------------------------------- */
/* Types                                                                       */
/* -------------------------------------------------------------------------- */

/** Internal (owner-facing) status. */
export type VerificationStatus = 'unverified' | 'issues_found' | 'verified' | 'expired';
/** What the public page + badge show. Never "issues found". */
export type PublicStatus = 'verified' | 'not_verified' | 'expired';
/** Which side of the app a scan looked at. */
export type Lens = 'outside' | 'code' | 'database';
export type OwnershipMethod = 'dns' | 'meta' | 'wellknown' | 'github';

export interface Ownership {
  method: OwnershipMethod;
  /** The host (or owner/repo for repo-only apps) the proof covers. */
  subject: string;
  verifiedAt: string;
  lastCheckedAt?: string;
  /** Consecutive failed daily re-checks (reset on success). */
  failures?: number;
}

export interface Entitlement {
  source: 'polar' | 'manual';
  orderId?: string;
  grantedAt: string;
  /** End of the included upkeep period; after it the badge needs a paid plan. */
  includedUntil: string;
}

export interface VerificationDoc {
  uid: string;
  appId: string;
  slug: string;
  appName: string;
  /** Host or repo display name shown publicly. */
  displayName: string;
  status: VerificationStatus;
  /** Why the status is what it is (owner-facing hint, coarse). */
  reason?: 'no_ownership' | 'no_entitlement' | 'not_tested' | 'blocking' | 'stale' | 'upkeep_ended' | null;
  ownership: Ownership | null;
  ownershipToken: string;
  entitlement: Entitlement | null;
  refundedOrderIds?: string[];
  /** Number of blocking findings (a count only, never the findings). */
  blocking: number;
  lenses: Lens[];
  lastScanIds: Partial<Record<Lens, string>>;
  lastTestedAt: string | null;
  verifiedAt: string | null;
  // --- public projection (what the page + badge show) ---
  publicStatus: PublicStatus;
  publicTestedAt: string | null;
  publicLenses: Lens[];
  /** While set and in the future, the public side still shows the last verified state. */
  graceUntil: string | null;
  /** Owner switch: false hides the public page entirely. */
  public: boolean;
  /** includedUntil value we already sent the "upkeep ending" warning for. */
  upkeepWarnedFor?: string | null;
  createdAt: string;
  updatedAt: string;
}

/** Plain-English list of what each lens tests. Shown on the public page. */
export const LENS_CHECKS: Record<Lens, string[]> = {
  outside: [
    'Secret keys exposed in the code your website sends to visitors',
    'Database tables anyone on the internet can read',
    'Files that should never be public (.env, .git, source maps)',
    'Which other websites are allowed to call your app (CORS)',
    'HTTPS and browser security settings',
  ],
  code: [
    'Secret keys committed to the code',
    'Database access rules written in the code',
    'Login checks on server routes',
    'Injection risks (database queries, commands, scripts)',
    'Payment and webhook signature checks',
    'Packages with known vulnerabilities',
  ],
  database: [
    'Who can read each database table (Row Level Security)',
    'A live, read-only test of what anonymous visitors can read',
  ],
};

export const LENS_LABEL: Record<Lens, string> = { outside: 'From the outside', code: 'Code', database: 'Database' };

export function checksFor(lenses: Lens[]): string[] {
  return lenses.flatMap((l) => LENS_CHECKS[l]);
}

/** e.g. "From the outside" or "From the outside, code and database". */
export function scopeLabel(lenses: Lens[]): string {
  const parts = lenses.map((l, i) => (i === 0 ? LENS_LABEL[l] : LENS_LABEL[l].toLowerCase()));
  if (parts.length <= 1) return parts[0] ?? '';
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/* -------------------------------------------------------------------------- */
/* Pure logic (unit-tested in isolation)                                       */
/* -------------------------------------------------------------------------- */

/** The minimum a finding needs to be judged blocking. */
export interface BlockingInput {
  severity?: string;
  confidence?: string;
  ruleId?: string;
  goodToHave?: boolean;
  dismissed?: boolean;
  fpKey?: string;
}

/**
 * A blocking finding stops verification: critical/high at high or medium
 * confidence, not "good to have". An owner dismissal does NOT clear it unless the
 * dismissal was approved by Veilguard (stops "mark it false positive, get a badge").
 */
export function isBlocking(f: BlockingInput, approvedKeys: Set<string>): boolean {
  if (f.severity !== 'critical' && f.severity !== 'high') return false;
  if (f.confidence !== 'high' && f.confidence !== 'medium') return false;
  if (isGoodToHave(f)) return false;
  if (f.dismissed && f.fpKey && approvedKeys.has(f.fpKey)) return false;
  return true;
}

export interface LensResult {
  scanId: string;
  finishedAt: string;
  blocking: number;
}

export interface ComputeInput {
  now: number;
  ownershipOk: boolean;
  entitled: boolean;
  /** Paid (Guard) or comp account: keeps the badge live past the included period. */
  upkeepActive: boolean;
  includedUntil: string | null;
  /** Lenses that must have a passing scan for this app. */
  required: Lens[];
  results: Partial<Record<Lens, LensResult>>;
  staleMs: number;
}

export interface ComputeOutput {
  status: VerificationStatus;
  reason: VerificationDoc['reason'];
  blocking: number;
  lenses: Lens[];
  lastTestedAt: string | null;
}

/** The internal verification state. Order matters: ownership/entitlement, then tests, then freshness. */
export function computeVerification(i: ComputeInput): ComputeOutput {
  const tested = (['outside', 'code', 'database'] as Lens[]).filter((l) => i.results[l]);
  const blocking = tested.reduce((n, l) => n + (i.results[l]?.blocking ?? 0), 0);
  const dates = tested.map((l) => i.results[l]!.finishedAt).sort();
  const lastTestedAt = dates.length ? dates[dates.length - 1]! : null;
  const base = { blocking, lenses: tested, lastTestedAt };

  if (!i.ownershipOk) return { ...base, status: 'unverified', reason: 'no_ownership' };
  if (!i.entitled) return { ...base, status: 'unverified', reason: 'no_entitlement' };
  if (i.required.length === 0 || i.required.some((l) => !i.results[l])) return { ...base, status: 'unverified', reason: 'not_tested' };
  if (blocking > 0) return { ...base, status: 'issues_found', reason: 'blocking' };
  if (tested.some((l) => i.now - new Date(i.results[l]!.finishedAt).getTime() > i.staleMs)) {
    return { ...base, status: 'expired', reason: 'stale' };
  }
  if (i.includedUntil && new Date(i.includedUntil).getTime() < i.now && !i.upkeepActive) {
    return { ...base, status: 'expired', reason: 'upkeep_ended' };
  }
  return { ...base, status: 'verified', reason: null };
}

export interface PublicState {
  publicStatus: PublicStatus;
  publicTestedAt: string | null;
  publicLenses: Lens[];
  graceUntil: string | null;
}

export interface Projection extends PublicState {
  /** A verified app just got a blocking finding: email the owner now (grace starts). */
  issuesStarted: boolean;
  /** The public side just stopped showing "verified". */
  lapsed: boolean;
}

/**
 * What the public page + badge show, given the previous public state and the new
 * internal state. A NEW blocking finding on a publicly verified app keeps the
 * public side on the last tested state for the grace window; every other loss of
 * verification (expiry, ownership, refund) shows immediately.
 */
export function projectPublic(prev: PublicState | null, next: ComputeOutput, now: number, graceMs: number): Projection {
  const wasVerified = prev?.publicStatus === 'verified';
  if (next.status === 'verified') {
    return { publicStatus: 'verified', publicTestedAt: next.lastTestedAt, publicLenses: next.lenses, graceUntil: null, issuesStarted: false, lapsed: false };
  }
  if (next.status === 'issues_found' && wasVerified) {
    const graceUntil = prev!.graceUntil ?? new Date(now + graceMs).toISOString();
    const issuesStarted = !prev!.graceUntil;
    if (now < new Date(graceUntil).getTime()) {
      return { publicStatus: 'verified', publicTestedAt: prev!.publicTestedAt, publicLenses: prev!.publicLenses, graceUntil, issuesStarted, lapsed: false };
    }
    return { publicStatus: 'not_verified', publicTestedAt: prev!.publicTestedAt, publicLenses: prev!.publicLenses, graceUntil: null, issuesStarted, lapsed: true };
  }
  return {
    publicStatus: next.status === 'expired' ? 'expired' : 'not_verified',
    publicTestedAt: prev?.publicTestedAt ?? null,
    publicLenses: prev?.publicLenses ?? [],
    graceUntil: null,
    issuesStarted: false,
    lapsed: wasVerified,
  };
}

/** Search engines may index the public page only while it shows "verified". */
export function isIndexable(d: Pick<VerificationDoc, 'publicStatus' | 'public'>): boolean {
  return d.public !== false && d.publicStatus === 'verified';
}

/** `<app-name>-<4 random chars>`, lowercase, URL-safe. */
export function makeSlug(name: string): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) || 'app';
  const alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
  const suffix = [...randomBytes(4)].map((b) => alphabet[b % alphabet.length]).join('');
  return `${base}-${suffix}`;
}

/* -------------------------------------------------------------------------- */
/* App ↔ scan matching                                                         */
/* -------------------------------------------------------------------------- */

/** Bare, normalized host (matches monitor.ts / the frontend `hostOf`). */
export function hostOf(value: string | undefined): string {
  if (!value) return '';
  try {
    return new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return value.trim().toLowerCase();
  }
}

/** What ownership proof must cover: the app's host, or its repo for repo-only apps. */
export function ownershipSubject(app: Pick<RegistryApp, 'url' | 'githubRepo'>): string {
  if (app.url) return hostOf(app.url);
  return (app.githubRepo ?? '').toLowerCase();
}

/** Did this scan look at the app from the outside (its live URL)? */
export function isOutsideScanOf(scan: ScanDoc, app: RegistryApp): boolean {
  if (!app.url) return false;
  const host = hostOf(app.url);
  if (scan.type === 'url') return hostOf(String(scan.target.value)) === host;
  if (scan.type === 'deep') return !!scan.sources?.url && hostOf(scan.sources.url) === host;
  return false;
}

/** Did this scan read the app's code (its connected repo)? */
export function isCodeScanOf(scan: ScanDoc, app: RegistryApp): boolean {
  if (scan.type !== 'deep' || !scan.sources?.github || !app.githubRepo) return false;
  return (scan.sources.githubRepo ?? '').toLowerCase() === app.githubRepo.toLowerCase();
}

/** Lenses a verification must pass: the outside view when the app has a URL, its code once it was ever scanned. */
export function requiredLenses(app: RegistryApp, scans: ScanDoc[]): Lens[] {
  const req: Lens[] = [];
  if (app.url) req.push('outside');
  const codeScan = scans.find((s) => s.status === 'done' && isCodeScanOf(s, app));
  if (codeScan || !app.url) req.push('code');
  if (codeScan?.sources?.supabase) req.push('database');
  return req;
}

/* -------------------------------------------------------------------------- */
/* Firestore I/O                                                               */
/* -------------------------------------------------------------------------- */

const docId = (uid: string, appId: string) => `${uid}__${appId}`;
export const verificationRef = (uid: string, appId: string) => getDb().collection('verifications').doc(docId(uid, appId));
const slugRef = (slug: string) => getDb().collection('verificationSlugs').doc(slug);

export async function getVerification(uid: string, appId: string): Promise<VerificationDoc | null> {
  const snap = await verificationRef(uid, appId).get();
  return snap.exists ? (snap.data() as VerificationDoc) : null;
}

export async function getVerificationBySlug(slug: string): Promise<VerificationDoc | null> {
  if (!/^[a-z0-9-]{3,48}$/.test(slug)) return null;
  const s = await slugRef(slug).get();
  if (!s.exists) return null;
  const { uid, appId } = s.data() as { uid: string; appId: string };
  return getVerification(uid, appId);
}

export async function findApp(uid: string, appId: string): Promise<{ user: UserDoc | null; app: RegistryApp | null }> {
  const user = await getUser(uid);
  return { user, app: userApps(user).find((a) => a.id === appId) ?? null };
}

const displayNameOf = (app: Pick<RegistryApp, 'url' | 'githubRepo' | 'name'>) => (app.url ? hostOf(app.url) : app.githubRepo || app.name);

/**
 * Create the verification doc (+ a unique slug) for an app if it doesn't exist
 * yet. Idempotent. Starts unverified with nothing public.
 */
export async function ensureVerification(uid: string, app: Pick<RegistryApp, 'id' | 'name' | 'url' | 'githubRepo'>): Promise<VerificationDoc> {
  const existing = await getVerification(uid, app.id);
  // A doc without a slug is only a refund placeholder (see revokeEntitlementForOrder).
  if (existing?.slug) return existing;
  for (let attempt = 0; attempt < 5; attempt++) {
    const slug = makeSlug(app.name || displayNameOf(app));
    const now = new Date().toISOString();
    const doc: VerificationDoc = {
      uid,
      appId: app.id,
      slug,
      appName: app.name || displayNameOf(app),
      displayName: displayNameOf(app),
      status: 'unverified',
      reason: 'no_ownership',
      ownership: null,
      ownershipToken: randomBytes(16).toString('hex'),
      entitlement: null,
      refundedOrderIds: [],
      blocking: 0,
      lenses: [],
      lastScanIds: {},
      lastTestedAt: null,
      verifiedAt: null,
      publicStatus: 'not_verified',
      publicTestedAt: null,
      publicLenses: [],
      graceUntil: null,
      public: true,
      upkeepWarnedFor: null,
      createdAt: now,
      updatedAt: now,
    };
    const created = await getDb().runTransaction(async (tx) => {
      const [v, s] = await Promise.all([tx.get(verificationRef(uid, app.id)), tx.get(slugRef(slug))]);
      const prior = v.exists ? (v.data() as Partial<VerificationDoc>) : null;
      if (prior?.slug) return prior as VerificationDoc; // raced: someone else created it
      if (s.exists) return null; // slug collision → retry with a new suffix
      const full = { ...doc, refundedOrderIds: prior?.refundedOrderIds ?? [] };
      tx.set(slugRef(slug), { uid, appId: app.id });
      tx.set(verificationRef(uid, app.id), full);
      return full;
    });
    if (created) return created;
  }
  throw new Error('could not allocate a verification slug');
}

/** fpKeys of dismissals Veilguard approved (scripts/approve-dismissal.ts) for this scan's app. */
async function approvedDismissalKeys(uid: string, scan: ScanDoc): Promise<Set<string>> {
  const out = new Set<string>();
  const ids = appKeysOf(scan).map((k) => `${uid}__${k.replace(/[/#?[\]]/g, '|')}`);
  const snaps = await Promise.all(ids.map((id) => getDb().collection('appDismissals').doc(id).get()));
  for (const s of snaps) {
    const keys = (s.data()?.keys ?? {}) as Record<string, { approved?: boolean }>;
    for (const [k, v] of Object.entries(keys)) if (v?.approved === true) out.add(k);
  }
  return out;
}

async function lensResult(uid: string, scan: ScanDoc): Promise<LensResult> {
  const [findings, approved] = await Promise.all([listFindings(scan.id), approvedDismissalKeys(uid, scan)]);
  const blocking = findings.filter((f) => isBlocking(f as BlockingInput, approved)).length;
  return { scanId: scan.id, finishedAt: scan.finishedAt ?? scan.createdAt, blocking };
}

const isActivePlan = (user: UserDoc | null) => !!user && (user.plan !== 'free' || !!user.comp);

/**
 * Recompute one app's verification from its latest scans and persist it.
 * Only existing docs are refreshed (the owner starts verification). Sends the
 * "new issue" and "lapsed" emails on the transitions. Returns the new doc.
 */
export async function refreshVerification(uid: string, appId: string, now = Date.now()): Promise<VerificationDoc | null> {
  const current = await getVerification(uid, appId);
  if (!current) return null;
  const { user, app } = await findApp(uid, appId);

  let out: ComputeOutput;
  const lastScanIds: Partial<Record<Lens, string>> = {};
  if (!app) {
    out = { status: 'unverified', reason: 'not_tested', blocking: 0, lenses: [], lastTestedAt: null };
  } else {
    const scans = (await listUserScans(uid)).filter((s) => s.status === 'done'); // newest first
    const results: Partial<Record<Lens, LensResult>> = {};
    const outside = scans.find((s) => isOutsideScanOf(s, app));
    const code = scans.find((s) => isCodeScanOf(s, app));
    if (outside) results.outside = await lensResult(uid, outside);
    if (code) {
      results.code = code.id === outside?.id ? results.outside : await lensResult(uid, code);
      // The database lens is read in the same deep scan; its findings are counted once.
      if (code.sources?.supabase) results.database = { ...results.code!, blocking: 0 };
    }
    for (const l of Object.keys(results) as Lens[]) lastScanIds[l] = results[l]!.scanId;
    const ownershipOk = !!current.ownership && current.ownership.subject === ownershipSubject(app);
    out = computeVerification({
      now,
      ownershipOk,
      entitled: !!current.entitlement || !!user?.comp,
      upkeepActive: isActivePlan(user),
      includedUntil: current.entitlement?.includedUntil ?? null,
      required: requiredLenses(app, scans),
      results,
      staleMs: config.verificationStaleDays * 864e5,
    });
  }

  const graceMs = config.verificationGraceHours * 3600_000;
  const result = await getDb().runTransaction(async (tx) => {
    const snap = await tx.get(verificationRef(uid, appId));
    if (!snap.exists) return null;
    const prev = snap.data() as VerificationDoc;
    const proj = projectPublic(prev, out, now, graceMs);
    const patch: Partial<VerificationDoc> = {
      status: out.status,
      reason: out.reason,
      blocking: out.blocking,
      lenses: out.lenses,
      lastScanIds,
      lastTestedAt: out.lastTestedAt,
      // "Verified since": kept while the public side stays verified (incl. grace).
      verifiedAt: proj.publicStatus === 'verified' ? (prev.publicStatus === 'verified' && prev.verifiedAt ? prev.verifiedAt : new Date(now).toISOString()) : null,
      publicStatus: proj.publicStatus,
      publicTestedAt: proj.publicTestedAt,
      publicLenses: proj.publicLenses,
      graceUntil: proj.graceUntil,
      ...(app ? { appName: app.name || prev.appName, displayName: displayNameOf(app) } : {}),
      updatedAt: new Date(now).toISOString(),
    };
    tx.set(verificationRef(uid, appId), patch, { merge: true });
    return { doc: { ...prev, ...patch } as VerificationDoc, proj };
  });
  if (!result) return null;

  const to = user?.alertEmail || user?.email;
  if (to) {
    const pageUrl = `${config.appBaseUrl}/verified/${result.doc.slug}`;
    const manageUrl = `${config.appBaseUrl}/apps`;
    try {
      if (result.proj.issuesStarted && result.proj.graceUntil) {
        await sendVerificationIssues({ to, appName: result.doc.appName, graceUntil: result.proj.graceUntil, manageUrl });
      }
      if (result.proj.lapsed) {
        await sendVerificationLapsed({ to, appName: result.doc.appName, reason: result.doc.reason ?? null, pageUrl, manageUrl });
      }
    } catch (e) {
      console.error(`[verification] email failed for ${uid}/${appId}:`, e);
    }
  }
  return result.doc;
}

/**
 * After a scan finishes: refresh the verification of every app of the owner this
 * scan looked at. Never throws (a verification problem must not fail a scan).
 */
export async function refreshVerificationsForScan(scanId: string): Promise<void> {
  try {
    const scan = await getScan(scanId);
    if (!scan?.ownerUid || scan.status !== 'done') return;
    const user = await getUser(scan.ownerUid);
    const apps = userApps(user).filter((a) => (scan.appId ? a.id === scan.appId : false) || isOutsideScanOf(scan, a) || isCodeScanOf(scan, a));
    for (const app of apps) await refreshVerification(scan.ownerUid, app.id);
  } catch (e) {
    console.error(`[verification] refresh after scan ${scanId} failed:`, e);
  }
}

/* -------------------------------------------------------------------------- */
/* Entitlement (granted ONLY by the Polar webhook or the manual grant script)  */
/* -------------------------------------------------------------------------- */

export type GrantResult = 'granted' | 'duplicate' | 'refunded';

/**
 * Grant the Verified entitlement for one app. Idempotent by orderId, and an order
 * already refunded (refund webhook arrived first) is never granted.
 */
export async function grantEntitlement(
  uid: string,
  app: Pick<RegistryApp, 'id' | 'name' | 'url' | 'githubRepo'>,
  grant: { source: Entitlement['source']; orderId?: string; grantedAt?: string },
): Promise<GrantResult> {
  await ensureVerification(uid, app);
  const grantedAt = grant.grantedAt ?? new Date().toISOString();
  const includedUntil = new Date(new Date(grantedAt).getTime() + config.verifiedIncludedDays * 864e5).toISOString();
  const res = await getDb().runTransaction(async (tx) => {
    const ref = verificationRef(uid, app.id);
    const d = (await tx.get(ref)).data() as VerificationDoc;
    if (grant.orderId && (d.refundedOrderIds ?? []).includes(grant.orderId)) return 'refunded' as const;
    if (grant.orderId && d.entitlement?.orderId === grant.orderId) return 'duplicate' as const;
    const entitlement: Entitlement = { source: grant.source, grantedAt, includedUntil, ...(grant.orderId ? { orderId: grant.orderId } : {}) };
    tx.set(ref, { entitlement, upkeepWarnedFor: null, updatedAt: new Date().toISOString() }, { merge: true });
    return 'granted' as const;
  });
  if (res === 'granted') await refreshVerification(uid, app.id);
  return res;
}

/**
 * Revoke the entitlement bought with `orderId` (full refund). Idempotent: the order
 * is remembered as refunded, so a replay or a late "paid" event changes nothing.
 */
export async function revokeEntitlementForOrder(uid: string, appId: string, orderId: string): Promise<'revoked' | 'noop'> {
  const ref = verificationRef(uid, appId);
  const res = await getDb().runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (!snap.exists) {
      // Refund before the doc existed (out-of-order delivery): remember the order only.
      tx.set(ref, { uid, appId, refundedOrderIds: [orderId] }, { merge: true });
      return 'noop' as const;
    }
    const d = snap.data() as VerificationDoc;
    const refunded = new Set(d.refundedOrderIds ?? []);
    const hadIt = d.entitlement?.orderId === orderId;
    if (refunded.has(orderId) && !hadIt) return 'noop' as const;
    refunded.add(orderId);
    tx.set(ref, { refundedOrderIds: [...refunded], ...(hadIt ? { entitlement: null } : {}), updatedAt: new Date().toISOString() }, { merge: true });
    return hadIt ? ('revoked' as const) : ('noop' as const);
  });
  if (res === 'revoked') await refreshVerification(uid, appId);
  return res;
}

/** Every verification doc (daily sweep). Fine at current scale, like listMonitoredApps. */
export async function listVerifications(): Promise<VerificationDoc[]> {
  const snap = await getDb().collection('verifications').get();
  return snap.docs.map((d) => d.data() as VerificationDoc).filter((d) => !!d.slug);
}

/** The safe public projection served by GET /public/verification/:slug. */
export function publicView(d: VerificationDoc) {
  const lenses = d.publicLenses ?? [];
  return {
    slug: d.slug,
    appName: d.appName,
    displayName: d.displayName,
    status: d.publicStatus,
    testedAt: d.publicTestedAt,
    verifiedSince: d.publicStatus === 'verified' ? d.verifiedAt : null,
    lenses,
    scope: scopeLabel(lenses),
    outsideOnly: lenses.length === 1 && lenses[0] === 'outside',
    checks: checksFor(lenses),
    indexable: isIndexable(d),
  };
}
