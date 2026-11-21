/**
 * Launch Check: one-time per app. "Before you launch, let us try to break in."
 *
 * Where things live (all SERVER-written; firestore.rules deny every client write):
 *   launchChecks/{uid}__{appId}              entitlement, eligibility, consent link, run state
 *   launchChecks/{uid}__{appId}/runs/{scanId} one attack run's result (proof, prompt, status)
 *   consents/{id}                            append-only consent records
 *
 * Rule 1 (never broken): no attack runs without an ACTIVE entitlement, stored
 * consent, and a live connection that matches the app. `canAttack` is the single
 * check; the API calls it before enqueueing and the worker calls it again.
 *
 * Veilguard never writes to the customer's code or database. Proof is counts and
 * redacted facts only. Copy is plain English, calm, no dashes, and never claims
 * an app is "secure"/"safe"; it says what was tested and when.
 */
import { createHash } from 'node:crypto';
import { getDb, getScan, getUser, getConnectionMeta, hasConnection, listFindingDocs, readPrivateFix, type PublicFinding } from './firestore.js';
import { isGoodToHave } from './goodToHave.js';
import { fpKey } from './fpkey.js';
import { config } from './config.js';
import { userApps } from './monitor.js';
import { manualStepsFor, composeLaunchPrompt, followUpPrompt, proofSentence, type PromptItem } from './launch-prompt.js';
import { sendLaunchAllClear } from './emails/senders.js';
import type { RegistryApp, ScanDoc } from './types.js';
import type { StrangerTable } from './stranger-access.js';

/* -------------------------------------------------------------------------- */
/* Types                                                                       */
/* -------------------------------------------------------------------------- */

/** 'code': no database seen behind the app; the check covers its code and live site. */
export type Backend = 'supabase' | 'firebase' | 'code';
export type IneligibleReason = 'no_backend' | 'firebase_needs_github' | 'project_mismatch' | 'not_connected' | 'unreachable';

export interface LaunchEntitlement {
  status: 'active' | 'refunded';
  source: 'polar' | 'manual' | 'comp';
  orderId?: string;
  purchasedAt: string;
  /** "Check my fix" reruns are included until this moment. */
  recheckUntil: string;
}

export interface LaunchCheck {
  uid: string;
  appId: string;
  appName: string;
  appUrl: string | null;
  backend: Backend | null;
  /** The connection(s) that proved ownership when eligibility was checked. */
  /**
   * supabaseRepoRef: Lovable Cloud style apps with no Supabase account to connect.
   * The connected repo is the proof (it points at the same project as the live app).
   */
  connections: { supabaseRef?: string; githubRepo?: string; supabaseRepoRef?: string };
  eligible: boolean;
  ineligibleReason: IneligibleReason | null;
  checkedAt: string | null;
  entitlement: LaunchEntitlement | null;
  refundedOrderIds: string[];
  consentId: string | null;
  /** The AI tool the prompt is written for (lovable, bolt, cursor, …). */
  tool: string | null;
  /** Owner's answer per open table: should anyone on the internet see it? */
  publicByChoice: Record<string, { public: boolean; at: string }>;
  firstRunScanId: string | null;
  lastRunScanId: string | null;
  runs: number;
  runsByDay: { date: string; count: number };
  lastRun: { scanId: string; status: 'running' | 'done' | 'error'; at: string } | null;
  allClearAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface LaunchProof {
  key: string;
  table: string;
  kind: 'table' | 'collection';
  sentence: string;
  count: number | null;
  approximate: boolean;
  empty: boolean;
  personal: boolean;
  personalHints: string[];
  publicByChoice: boolean | null;
}

export interface LaunchIssue {
  key: string;
  title: string;
  severity: string;
  whyItMatters: string;
  where?: string;
  findingId: string;
  /** Third-party data credit (e.g. "Vulnerability data: GitHub Advisory Database (CC-BY 4.0)"). */
  credit?: string;
}

export interface LaunchRun {
  scanId: string;
  kind: 'first' | 'recheck';
  testedAt: string;
  /** What this run actually tested (honest report copy). */
  tested: { database: boolean; code: boolean; outside: boolean };
  proofs: LaunchProof[];
  issues: LaunchIssue[];
  /** Open tables still waiting for a "public by choice" answer (blocks the prompt). */
  needsChoice: string[];
  prompt: string | null;
  promptTool: string | null;
  promptHash: string | null;
  manualSteps: { key: string; title: string; steps: string[] }[];
  status: { key: string; title: string; state: 'fixed' | 'not_yet' | 'new'; followUpPrompt?: string }[] | null;
  publicTables: string[];
  ownerDismissed: string[];
  allClear: boolean;
}

/* -------------------------------------------------------------------------- */
/* Refs + reads                                                                */
/* -------------------------------------------------------------------------- */

export const launchId = (uid: string, appId: string) => `${uid}__${appId}`;
export const launchRef = (uid: string, appId: string) => getDb().collection('launchChecks').doc(launchId(uid, appId));
export const runRef = (uid: string, appId: string, scanId: string) => launchRef(uid, appId).collection('runs').doc(scanId);

export async function getLaunch(uid: string, appId: string): Promise<LaunchCheck | null> {
  const s = await launchRef(uid, appId).get();
  return s.exists && (s.data() as LaunchCheck).uid ? (s.data() as LaunchCheck) : null;
}

export async function getRun(uid: string, appId: string, scanId: string): Promise<LaunchRun | null> {
  const s = await runRef(uid, appId, scanId).get();
  return s.exists ? (s.data() as LaunchRun) : null;
}

export async function findApp(uid: string, appId: string): Promise<RegistryApp | null> {
  return userApps(await getUser(uid)).find((a) => a.id === appId) ?? null;
}

const today = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);

/** Create the doc (idempotent) with nothing unlocked. */
export async function ensureLaunch(uid: string, app: Pick<RegistryApp, 'id' | 'name' | 'url'>): Promise<LaunchCheck> {
  const existing = await getLaunch(uid, app.id);
  if (existing) return existing;
  const now = new Date().toISOString();
  const doc: LaunchCheck = {
    uid,
    appId: app.id,
    appName: app.name,
    appUrl: app.url ?? null,
    backend: null,
    connections: {},
    eligible: false,
    ineligibleReason: null,
    checkedAt: null,
    entitlement: null,
    refundedOrderIds: [],
    consentId: null,
    tool: null,
    publicByChoice: {},
    firstRunScanId: null,
    lastRunScanId: null,
    runs: 0,
    runsByDay: { date: today(), count: 0 },
    lastRun: null,
    allClearAt: null,
    createdAt: now,
    updatedAt: now,
  };
  await getDb().runTransaction(async (tx) => {
    const snap = await tx.get(launchRef(uid, app.id));
    const prior = snap.exists ? (snap.data() as Partial<LaunchCheck>) : null;
    if (prior?.uid) return;
    // Keep any refund remembered before the doc existed (out-of-order webhook).
    tx.set(launchRef(uid, app.id), { ...doc, refundedOrderIds: prior?.refundedOrderIds ?? [] });
  });
  return (await getLaunch(uid, app.id))!;
}

/* -------------------------------------------------------------------------- */
/* Consent                                                                     */
/* -------------------------------------------------------------------------- */

/** The exact wording the customer agrees to. Versioned; the hash is stored with each consent. */
export const CONSENT_TEXT =
  'I own this app, or I am allowed to act for its owner, and I authorise Veilguard to try to break into it to test it. Veilguard only reads, never changes my app, code or data, and stores counts, not my records.';

export async function recordConsent(uid: string, launch: LaunchCheck, answers: { ownsApp: boolean; authorizeTesting: boolean; textVersion: string }): Promise<string> {
  const ref = getDb().collection('consents').doc();
  await ref.set({
    id: ref.id,
    uid,
    appId: launch.appId,
    textVersion: answers.textVersion,
    textHash: createHash('sha256').update(CONSENT_TEXT).digest('hex'),
    ownsApp: true,
    authorizeTesting: true,
    connections: launch.connections,
    at: new Date().toISOString(),
  });
  await launchRef(uid, launch.appId).set({ consentId: ref.id, updatedAt: new Date().toISOString() }, { merge: true });
  return ref.id;
}

/* -------------------------------------------------------------------------- */
/* Entitlement: granted ONLY by the Polar webhook or scripts/launch-grant.ts   */
/* -------------------------------------------------------------------------- */

export type GrantResult = 'granted' | 'duplicate' | 'refunded';

export async function grantLaunch(
  uid: string,
  app: Pick<RegistryApp, 'id' | 'name' | 'url'>,
  grant: { source: LaunchEntitlement['source']; orderId?: string; purchasedAt?: string },
): Promise<GrantResult> {
  await ensureLaunch(uid, app);
  const purchasedAt = grant.purchasedAt ?? new Date().toISOString();
  const recheckUntil = new Date(new Date(purchasedAt).getTime() + config.launchRecheckDays * 864e5).toISOString();
  return getDb().runTransaction(async (tx) => {
    const ref = launchRef(uid, app.id);
    const d = (await tx.get(ref)).data() as LaunchCheck;
    if (grant.orderId && (d.refundedOrderIds ?? []).includes(grant.orderId)) return 'refunded' as const;
    if (grant.orderId && d.entitlement?.orderId === grant.orderId) return 'duplicate' as const;
    const entitlement: LaunchEntitlement = { status: 'active', source: grant.source, purchasedAt, recheckUntil, ...(grant.orderId ? { orderId: grant.orderId } : {}) };
    tx.set(ref, { entitlement, updatedAt: new Date().toISOString() }, { merge: true });
    return 'granted' as const;
  });
}

/** Full refund: the entitlement stops. Idempotent; a refund before "paid" is remembered. */
export async function refundLaunch(uid: string, appId: string, orderId: string): Promise<'refunded' | 'noop'> {
  const ref = launchRef(uid, appId);
  return getDb().runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (!snap.exists) {
      tx.set(ref, { refundedOrderIds: [orderId] }, { merge: true });
      return 'noop' as const;
    }
    const d = snap.data() as LaunchCheck;
    const refunded = new Set(d.refundedOrderIds ?? []);
    const hit = d.entitlement?.orderId === orderId && d.entitlement.status === 'active';
    refunded.add(orderId);
    tx.set(ref, { refundedOrderIds: [...refunded], ...(hit ? { entitlement: { ...d.entitlement!, status: 'refunded' } } : {}), updatedAt: new Date().toISOString() }, { merge: true });
    return hit ? ('refunded' as const) : ('noop' as const);
  });
}

/* -------------------------------------------------------------------------- */
/* Rule 1                                                                      */
/* -------------------------------------------------------------------------- */

export type AttackRefusal = 'no_launch' | 'no_entitlement' | 'refunded' | 'no_consent' | 'not_eligible' | 'not_connected' | 'window_over';

/**
 * The single gate in front of every attack. A live connection matching the one
 * that proved ownership must still exist (disconnecting stops testing at once).
 */
export async function canAttack(uid: string, appId: string, opts: { now?: number; skipWindow?: boolean } = {}): Promise<{ ok: true; launch: LaunchCheck } | { ok: false; reason: AttackRefusal }> {
  const l = await getLaunch(uid, appId);
  if (!l) return { ok: false, reason: 'no_launch' };
  if (!l.entitlement) return { ok: false, reason: 'no_entitlement' };
  if (l.entitlement.status !== 'active') return { ok: false, reason: 'refunded' };
  if (!l.consentId) return { ok: false, reason: 'no_consent' };
  if (!l.eligible || !l.backend) return { ok: false, reason: 'not_eligible' };
  if (l.connections.supabaseRef) {
    const meta = await getConnectionMeta(uid, 'supabase');
    if (!meta || meta.projectRef !== l.connections.supabaseRef) return { ok: false, reason: 'not_connected' };
  }
  if (l.connections.githubRepo && !(await hasConnection(uid, 'github'))) return { ok: false, reason: 'not_connected' };
  if (!l.connections.supabaseRef && !l.connections.githubRepo) return { ok: false, reason: 'not_connected' };
  // The window is checked when a run is requested; the worker passes skipWindow.
  const now = opts.now ?? Date.now();
  if (!opts.skipWindow && l.runs > 0 && now > new Date(l.entitlement.recheckUntil).getTime()) return { ok: false, reason: 'window_over' };
  return { ok: true, launch: l };
}

/** Count one run against today's limit atomically. False when the limit is reached. */
export async function takeRunSlot(uid: string, appId: string, now = Date.now()): Promise<boolean> {
  return getDb().runTransaction(async (tx) => {
    const ref = launchRef(uid, appId);
    const d = (await tx.get(ref)).data() as LaunchCheck;
    const day = today(now);
    const used = d.runsByDay?.date === day ? d.runsByDay.count : 0;
    if (used >= config.launchRunsPerDay) return false;
    tx.set(ref, { runsByDay: { date: day, count: used + 1 } }, { merge: true });
    return true;
  });
}

export function runsLeftToday(l: Pick<LaunchCheck, 'runsByDay'>, now = Date.now()): number {
  const used = l.runsByDay?.date === today(now) ? l.runsByDay.count : 0;
  return Math.max(0, config.launchRunsPerDay - used);
}

/* -------------------------------------------------------------------------- */
/* Turning a finished run into proof, one prompt, and Fixed / Not yet          */
/* -------------------------------------------------------------------------- */

export const ATTACK_RULE_ID = 'ATTACK_STRANGER_READ';
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** Stranger-access data the worker attaches to an attack finding (names and counts only). */
export type AttackData = Pick<StrangerTable, 'name' | 'kind' | 'count' | 'countKind' | 'openByRule' | 'reason' | 'personal' | 'personalHints'>;

const whereOf = (f: PublicFinding) => f.location?.file ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}` : f.location?.url;

/** Static rule findings about a table the live attack already covers (or the owner made public) are folded into it. */
function coveredTable(f: PublicFinding, tables: string[]): boolean {
  if (!/^(DATABASE|SPLINTER)_/.test(f.ruleId)) return false;
  const hay = `${f.title} ${f.location?.url ?? ''} ${f.location?.file ?? ''}`.toLowerCase();
  return tables.some((t) => new RegExp(`["'\`\\s:.]${t.replace(/[^a-z0-9_]/gi, '')}["'\`\\s:.]|\\b${t}\\b`, 'i').test(hay));
}

/**
 * Build (or rebuild) the result for one run. Safe to call again after the owner
 * answers "public by choice", dismisses a code finding, or changes the tool: the
 * prompt is regenerated only when what it covers actually changed.
 */
export async function finalizeRun(uid: string, appId: string, scanId: string, opts: { kind?: 'first' | 'recheck'; useAi?: boolean } = {}): Promise<LaunchRun | null> {
  const launch = await getLaunch(uid, appId);
  const scan = await getScan(scanId);
  if (!launch || !scan || scan.status !== 'done') return null;
  const prev = await getRun(uid, appId, scanId);
  const kind = opts.kind ?? prev?.kind ?? (launch.firstRunScanId === scanId ? 'first' : 'recheck');

  const docs = await listFindingDocs(scanId);
  const attacks = docs.filter((d) => d.finding.ruleId === ATTACK_RULE_ID);
  const tableNames = attacks.map((d) => ((d.finding as unknown as { attack: AttackData }).attack?.name ?? '').toLowerCase());

  const proofs: LaunchProof[] = attacks.map(({ finding }) => {
    const a = (finding as unknown as { attack: AttackData }).attack;
    const choice = launch.publicByChoice[a.name.toLowerCase()];
    return {
      key: `table:${a.name.toLowerCase()}`,
      table: a.name,
      kind: a.kind,
      sentence: proofSentence(a),
      count: a.count,
      approximate: a.countKind === 'estimated',
      empty: (a.count ?? 0) === 0,
      personal: a.personal,
      personalHints: a.personalHints ?? [],
      publicByChoice: choice ? choice.public : null,
    };
  });
  const needsChoice = proofs.filter((p) => p.publicByChoice === null).map((p) => p.table);
  const publicTables = proofs.filter((p) => p.publicByChoice === true).map((p) => p.table);

  const code = docs.filter(({ finding: f }) =>
    f.ruleId !== ATTACK_RULE_ID && !isGoodToHave(f) && SEV_RANK[f.severity]! >= SEV_RANK.medium! && f.confidence !== 'low' && !coveredTable(f, tableNames),
  );
  const dismissed = code.filter(({ finding: f }) => (f as { dismissed?: boolean }).dismissed);
  const issues: LaunchIssue[] = code
    .filter(({ finding: f }) => !(f as { dismissed?: boolean }).dismissed)
    .map(({ id, finding: f }) => ({ key: `code:${fpKey(f)}`, title: f.title, severity: f.severity, whyItMatters: f.whyItMatters, where: whereOf(f), findingId: id, ...(f.credit ? { credit: f.credit } : {}) }))
    .sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0));

  // What the prompt has to fix: every open table the owner did NOT make public, plus code issues.
  const openProofs = proofs.filter((p) => p.publicByChoice !== true);
  const items: PromptItem[] = [
    ...openProofs.map((p) => ({ key: p.key, kind: 'table' as const, title: p.sentence, table: p.table, backend: launch.backend === 'firebase' ? 'firebase' as const : 'supabase' as const, tableKind: p.kind })),
    ...(await Promise.all(issues.map(async (i) => {
      const f = docs.find((d) => d.id === i.findingId)?.finding;
      // The finding's own fix (kept in its private doc, server only).
      const fix = (await readPrivateFix(scanId, i.findingId).catch(() => null))?.fix;
      return { key: i.key, kind: 'code' as const, title: i.title, ruleId: f?.ruleId ?? '', where: i.where, whyItMatters: i.whyItMatters, ...(fix ? { fix } : {}) };
    }))),
  ];
  const manualSteps = manualStepsFor(items);
  const tool = launch.tool ?? 'other';
  const promptHash = createHash('sha256').update(JSON.stringify({ tool, keys: items.map((i) => i.key).sort() })).digest('hex').slice(0, 24);

  let prompt: string | null = prev?.promptHash === promptHash ? prev.prompt : null;
  if (needsChoice.length === 0 && items.length > 0 && !prompt) {
    prompt = await composeLaunchPrompt(items, tool, { useAi: opts.useAi ?? kind === 'first' });
  }
  if (items.length === 0) prompt = null;

  // Rechecks: compare with the previous run's open problems.
  let status: LaunchRun['status'] = null;
  if (kind === 'recheck') {
    const before = await previousRun(uid, appId, scanId);
    if (before) {
      const nowKeys = new Set(items.map((i) => i.key));
      const beforeItems = [
        ...before.proofs.filter((p) => p.publicByChoice !== true).map((p) => ({ key: p.key, title: p.sentence })),
        ...before.issues.map((i) => ({ key: i.key, title: i.title })),
      ];
      const beforeKeys = new Set(beforeItems.map((i) => i.key));
      status = [
        ...beforeItems.map((b) => {
          const still = items.find((i) => i.key === b.key);
          return nowKeys.has(b.key)
            ? { key: b.key, title: b.title, state: 'not_yet' as const, followUpPrompt: followUpPrompt(still!, tool) }
            : { key: b.key, title: b.title, state: 'fixed' as const };
        }),
        ...items.filter((i) => !beforeKeys.has(i.key)).map((i) => ({ key: i.key, title: i.title, state: 'new' as const })),
      ];
    }
  }

  const blockingCode = issues.some((i) => i.severity === 'critical' || i.severity === 'high');
  const databaseTested = !!(scan.sources?.supabase || scan.sources?.firebase || (scan.sources?.supabaseRepoRef && (scan.launch?.tablesChecked ?? 0) > 0));
  // No launch report unless the database attack really ran.
  // A code-and-site check has no database to test; the others only count once it ran.
  const allClear = (databaseTested || launch.backend === 'code') && needsChoice.length === 0 && openProofs.length === 0 && !blockingCode;

  const run: LaunchRun = {
    scanId,
    kind,
    testedAt: scan.finishedAt ?? scan.createdAt,
    tested: { database: databaseTested, code: !!scan.sources?.github, outside: !!scan.sources?.url },
    proofs,
    issues,
    needsChoice,
    prompt,
    promptTool: prompt ? tool : null,
    promptHash: prompt ? promptHash : null,
    manualSteps,
    status,
    publicTables,
    ownerDismissed: dismissed.map(({ finding: f }) => f.title),
    allClear,
  };
  await runRef(uid, appId, scanId).set(run);

  const wasClear = !!launch.allClearAt;
  const patch: Partial<LaunchCheck> & Record<string, unknown> = { lastRun: { scanId, status: 'done', at: new Date().toISOString() }, updatedAt: new Date().toISOString() };
  if (launch.lastRunScanId === scanId || !launch.lastRunScanId) patch.allClearAt = allClear ? (launch.allClearAt ?? new Date().toISOString()) : null;
  await launchRef(uid, appId).set(patch, { merge: true });

  if (allClear && !wasClear && launch.lastRunScanId === scanId) {
    const user = await getUser(uid);
    const to = user?.alertEmail || user?.email;
    if (to) await sendLaunchAllClear({ to, appName: launch.appName, testedAt: run.testedAt, appId }).catch((e) => console.error('[launch] all-clear email:', e));
  }
  return run;
}

/** The run just before `scanId` (by creation time), for the recheck comparison. */
async function previousRun(uid: string, appId: string, scanId: string): Promise<LaunchRun | null> {
  const snap = await launchRef(uid, appId).collection('runs').get();
  const runs = snap.docs.map((d) => d.data() as LaunchRun).filter((r) => r.scanId !== scanId);
  const me = await getScan(scanId);
  const myTime = me?.createdAt ?? '';
  const older = await Promise.all(runs.map(async (r) => ({ r, at: (await getScan(r.scanId))?.createdAt ?? '' })));
  return older.filter((x) => x.at < myTime).sort((a, b) => (a.at < b.at ? 1 : -1))[0]?.r ?? null;
}

/** Worker hook after a launch scan finishes. Never throws. */
export async function onLaunchScanDone(scan: ScanDoc, ok: boolean): Promise<void> {
  try {
    if (scan.origin !== 'launch' || !scan.ownerUid || !scan.appId) return;
    if (!ok) {
      await launchRef(scan.ownerUid, scan.appId).set({ lastRun: { scanId: scan.id, status: 'error', at: new Date().toISOString() } }, { merge: true });
      return;
    }
    await finalizeRun(scan.ownerUid, scan.appId, scan.id);
  } catch (e) {
    console.error(`[launch] finalize after scan ${scan.id} failed:`, e);
  }
}

