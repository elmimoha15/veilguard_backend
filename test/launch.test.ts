/**
 * Launch Check — emulator integration over HTTP: rules, eligibility (Supabase +
 * Firebase), consent, checkout, Polar order.paid / order.refunded, rule 1 on
 * every run, the daily limit, the attack run with proof, "public by choice",
 * owner dismissals, the recheck loop (Fixed / Not yet), all clear + the PDF.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import type { Server } from 'node:http';
import { mkdtempSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Webhook } from 'standardwebhooks';
import { doc, getDoc, setDoc, updateDoc, collection, getDocs } from 'firebase/firestore';
import type { Polar } from '@polar-sh/sdk';
import { createDevServer } from '../functions/src/local-server.js';
import { getDb, getScan } from '../shared/src/firestore.js';
import { setPolarClient } from '../shared/src/polar.js';
import { getSentEmails, resetSentEmails } from '../shared/src/email.js';
import { config } from '../shared/src/config.js';
import { getLaunch, getRun, launchRef, type LaunchRun } from '../shared/src/launch.js';
import { setLiveBackendResolver } from '../functions/src/launchEligibility.js';
import { setNucleiRunner } from '../shared/src/nuclei.js';
import { createDeepScanDoc } from '../shared/src/firestore.js';
import { runScanJob } from '../worker/src/runScan.js';
import { waitForTerminal, sleep } from './harness.js';
import { authedClient, isPermissionDenied, type AuthedClientHandle } from './client.js';
import type { RegistryApp } from '../shared/src/types.js';

const SECRET = 'test-polar-secret-launch';
const PRODUCT = 'prod_launch';
const REF = 'abcdefghijklmnopqrst';
const FX = resolve('test-fixtures/launch-app');
let server: Server;
let baseUrl = '';
let m = 0;
const uniq = () => `${Date.now()}${++m}`;
const handles: AuthedClientHandle[] = [];
const temps: string[] = [];

async function post(path: string, body: unknown, token?: string) {
  const res = await fetch(`${baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
  const ct = res.headers.get('content-type') ?? '';
  return { status: res.status, ct, body: (ct.includes('json') ? await res.json() : await res.arrayBuffer()) as any };
}
function signed(body: string, id: string) {
  const wh = new Webhook(Buffer.from(SECRET, 'utf-8').toString('base64'));
  const ts = new Date();
  return { 'content-type': 'application/json', 'webhook-id': id, 'webhook-timestamp': Math.floor(ts.getTime() / 1000).toString(), 'webhook-signature': wh.sign(id, ts, body) };
}
async function webhook(payload: unknown) {
  const body = JSON.stringify(payload);
  const res = await fetch(`${baseUrl}/polarWebhook`, { method: 'POST', headers: signed(body, `msg_${uniq()}`), body });
  return (await res.json()) as any;
}
const order = (type: 'order.paid' | 'order.refunded', uid: string, appId: string, id: string, over: Record<string, unknown> = {}) => ({
  type,
  data: { id, status: type === 'order.paid' ? 'paid' : 'refunded', product_id: PRODUCT, total_amount: 3900, refunded_amount: type === 'order.paid' ? 0 : 3900, created_at: new Date().toISOString(), customer: { external_id: uid }, metadata: { uid, appId, kind: 'launch' }, ...over },
});

/** A copy of a fixture the mock connection points at, so a test can "apply the fix". */
function liveFixture(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'vg-launch-'));
  temps.push(dir);
  cpSync(join(FX, name), dir, { recursive: true });
  return dir;
}
const applyFix = (dir: string, fixed: string) => cpSync(join(FX, fixed), dir, { recursive: true, force: true });

async function user() {
  const a = await authedClient(`launch-${uniq()}@test.dev`, 'password123', 'free');
  handles.push(a);
  await post('/me', {}, a.token);
  return a;
}
async function addApp(uid: string, over: Partial<RegistryApp> = {}): Promise<RegistryApp> {
  const app: RegistryApp = { id: `app${uniq()}`, name: 'Shop', url: 'https://shop.example.com', createdAt: new Date().toISOString(), ...over };
  await getDb().collection('users').doc(uid).set({ apps: [app], onboarding: { builtWith: ['Lovable'] } }, { merge: true });
  return app;
}

/** Owner with a Supabase app: connected, eligible, consented and paid. Returns the live fixture dir. */
async function readySupabase(opts: { pay?: boolean; consent?: boolean } = {}) {
  const a = await user();
  const app = await addApp(a.uid);
  const dir = liveFixture('supabase-vulnerable');
  await post('/connectSupabase', { policiesPath: dir, projectRef: REF }, a.token);
  const prep = await post('/launch/prepare', { appId: app.id }, a.token);
  if (opts.consent !== false) await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
  if (opts.pay !== false) await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
  return { a, app, dir, prep };
}

async function runAndWait(token: string, appId: string, uid: string): Promise<{ scanId: string; run: LaunchRun }> {
  const r = await post('/launch/run', { appId }, token);
  if (r.status !== 202) throw new Error(`run refused: ${r.status} ${JSON.stringify(r.body)}`);
  await waitForTerminal(r.body.scanId, 60_000);
  for (let i = 0; i < 100; i++) {
    const run = await getRun(uid, appId, r.body.scanId);
    if (run) return { scanId: r.body.scanId, run };
    await sleep(100);
  }
  throw new Error('run result never appeared');
}

const fakePolar = { checkouts: { create: async (args: { metadata?: Record<string, unknown> }) => { lastCheckout = args; return { url: 'https://sandbox.polar.sh/checkout/launch' }; } } } as unknown as Polar;
let lastCheckout: { metadata?: Record<string, unknown> } = {};

beforeAll(async () => {
  process.env.POLAR_ACCESS_TOKEN = 'test-token';
  process.env.POLAR_WEBHOOK_SECRET = SECRET;
  process.env.LAUNCH_CHECK_PRODUCT = PRODUCT;
  // Offline and free: the dev server loads .env but never overrides a set key.
  process.env.ANTHROPIC_API_KEY = '';
  setPolarClient(fakePolar);
  setLiveBackendResolver(async (url) => (url.includes('firebase') ? { reachable: true, firebaseProject: 'launch-shop-1a2b' } : url.includes('nobackend') ? { reachable: true } : { reachable: true, supabaseRef: REF }));
  await new Promise<void>((done) => {
    const app = createDevServer();
    server = app.listen(0, '127.0.0.1', () => {
      const ad = server.address();
      baseUrl = `http://127.0.0.1:${typeof ad === 'object' && ad ? ad.port : 0}`;
      done();
    });
  });
  await getScan('warmup');
});
afterAll(async () => {
  delete process.env.POLAR_ACCESS_TOKEN; delete process.env.POLAR_WEBHOOK_SECRET; delete process.env.LAUNCH_CHECK_PRODUCT;
  setPolarClient(null);
  setLiveBackendResolver(null);
  await Promise.all(handles.map((h) => h.close()));
  for (const d of temps) rmSync(d, { recursive: true, force: true });
  await new Promise<void>((r) => server.close(() => r()));
});
beforeEach(() => resetSentEmails());

describe('A: rules', () => {
  it('owner reads its own launch doc, runs and consent; nobody writes them; no cross-user reads', async () => {
    const { a, app } = await readySupabase();
    const id = `${a.uid}__${app.id}`;
    expect((await getDoc(doc(a.db, 'launchChecks', id))).exists()).toBe(true);
    // A listener may start before the doc exists.
    expect((await getDoc(doc(a.db, 'launchChecks', `${a.uid}__not-yet`))).exists()).toBe(false);
    const deny = async (fn: () => Promise<unknown>) => { try { await fn(); return false; } catch (e) { return isPermissionDenied(e); } };
    expect(await deny(() => updateDoc(doc(a.db, 'launchChecks', id), { entitlement: { status: 'active' } }))).toBe(true);
    expect(await deny(() => setDoc(doc(a.db, 'launchChecks', `${a.uid}__mine`), { uid: a.uid, entitlement: { status: 'active' } }))).toBe(true);
    expect(await deny(() => setDoc(doc(a.db, 'consents', 'fake'), { uid: a.uid }))).toBe(true);
    const consentId = (await getLaunch(a.uid, app.id))!.consentId!;
    expect((await getDoc(doc(a.db, 'consents', consentId))).exists()).toBe(true);
    const b = await user();
    expect(await deny(() => getDoc(doc(b.db, 'launchChecks', id)))).toBe(true);
    expect(await deny(() => getDoc(doc(b.db, 'consents', consentId)))).toBe(true);
    expect(await deny(() => getDocs(collection(b.db, 'launchChecks', id, 'runs')))).toBe(true);
  });
});

describe('B: eligibility, consent, checkout', () => {
  it('Supabase: not connected, wrong project, then eligible; tool comes from onboarding', async () => {
    const a = await user();
    const app = await addApp(a.uid);
    let p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: false, ineligibleReason: 'not_connected', backend: 'supabase' });
    await post('/connectSupabase', { policiesPath: liveFixture('supabase-vulnerable'), projectRef: 'zzzzzzzzzzzzzzzzzzzz' }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch.ineligibleReason).toBe('project_mismatch');
    await post('/connectSupabase', { policiesPath: liveFixture('supabase-vulnerable'), projectRef: REF }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: true, ineligibleReason: null, connections: { supabaseRef: REF }, tool: 'lovable' });
    expect(p.body).toMatchObject({ priceUsd: 39, recheckDays: 30, consentVersion: config.launchConsentVersion });
  });

  it('Firebase: needs GitHub, then the repo projectId must match the live app', async () => {
    const a = await user();
    const app = await addApp(a.uid, { url: 'https://firebase-shop.example.com' });
    let p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: false, ineligibleReason: 'firebase_needs_github', backend: 'firebase' });
    await post('/connectGitHub', { repoPath: resolve('test-fixtures/supabase-broken-rls') }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch.ineligibleReason).toBe('project_mismatch');
    await post('/connectGitHub', { repoPath: join(FX, 'firebase-vulnerable') }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: true, backend: 'firebase' });
  });

  it('Lovable Cloud: no Supabase account, so the connected repo must point at the live project', async () => {
    const a = await user();
    const app = await addApp(a.uid);
    await post('/connectGitHub', { repoPath: join(FX, 'firebase-vulnerable') }, a.token);
    let p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: false, ineligibleReason: 'not_connected', backend: 'supabase' });
    await post('/connectGitHub', { repoPath: join(FX, 'lovable-cloud') }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: true, backend: 'supabase', connections: { supabaseRepoRef: REF } });
    expect(p.body.launch.connections.supabaseRef).toBeUndefined();
  });

  it('an owner/testing email on the comp list gets the Launch Check with no checkout; others still pay', async () => {
    const email = `launch-comp-${uniq()}@test.dev`;
    const a = await authedClient(email, 'password123', 'free');
    handles.push(a);
    await post('/me', {}, a.token);
    const app = await addApp(a.uid);
    await post('/connectSupabase', { policiesPath: liveFixture('supabase-vulnerable'), projectRef: REF }, a.token);
    const prep = await post('/launch/prepare', { appId: app.id }, a.token);
    process.env.COMP_GUARD_EMAILS = `someone@test.dev, ${email.toUpperCase()}`;
    try {
      // Consent is still required first.
      expect((await post('/launch/checkout', { appId: app.id }, a.token)).status).toBe(409);
      await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
      const c = await post('/launch/checkout', { appId: app.id }, a.token);
      expect(c.body).toEqual({ granted: true });
      expect((await getLaunch(a.uid, app.id))!.entitlement).toMatchObject({ status: 'active', source: 'comp' });
      // Anyone else still goes through checkout.
      const other = await readySupabase({ pay: false });
      const oc = await post('/launch/checkout', { appId: other.app.id }, other.a.token);
      expect(oc.body.granted).toBeUndefined();
      expect(oc.body.url).toBeTruthy();
    } finally {
      delete process.env.COMP_GUARD_EMAILS;
    }
  });

  it('no database seen: GitHub makes it a code and live site check; without GitHub, no checkout', async () => {
    const a = await user();
    const app = await addApp(a.uid, { url: 'https://nobackend.example.com' });
    let p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: false, ineligibleReason: 'not_connected', backend: 'code' });
    expect((await post('/launch/checkout', { appId: app.id }, a.token)).status).toBe(409);
    await post('/connectGitHub', { repoPath: join(FX, 'firebase-fixed') }, a.token);
    p = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(p.body.launch).toMatchObject({ eligible: true, backend: 'code' });
    await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: p.body.consentVersion }, a.token);
    await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
    const first = await runAndWait(a.token, app.id, a.uid);
    const scan = await getScan(first.scanId);
    expect(scan?.sources?.supabase).toBeFalsy();
    expect(scan?.sources?.firebase).toBeFalsy();
    expect(first.run.proofs).toEqual([]);
    expect(first.run.tested).toMatchObject({ database: false, code: true });
  });

  it('consent needs the box ticked and the current wording; checkout needs consent and never grants', async () => {
    const { a, app, prep } = await readySupabase({ consent: false, pay: false });
    expect((await post('/launch/checkout', { appId: app.id }, a.token)).status).toBe(409);
    expect((await post('/launch/consent', { appId: app.id, ownsApp: false, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token)).status).toBe(400);
    expect((await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: 'old' }, a.token)).status).toBe(409);
    const ok = await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
    expect(ok.status).toBe(200);
    const consent = (await getDb().collection('consents').doc(ok.body.consentId).get()).data()!;
    expect(consent).toMatchObject({ uid: a.uid, appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: config.launchConsentVersion, connections: { supabaseRef: REF } });
    expect(typeof consent.at).toBe('string');
    expect(consent.textHash).toMatch(/^[a-f0-9]{64}$/);
    const co = await post('/launch/checkout', { appId: app.id }, a.token);
    expect(co.status).toBe(200);
    expect(lastCheckout.metadata).toMatchObject({ uid: a.uid, appId: app.id, kind: 'launch' });
    expect((await getLaunch(a.uid, app.id))!.entitlement).toBeNull();
  });
});

describe('C: Polar webhook', () => {
  it('paid grants once with a 30 day window; replay is a duplicate; other products ignored; missing app ignored', async () => {
    const { a, app } = await readySupabase({ pay: false });
    const r1 = await webhook(order('order.paid', a.uid, app.id, 'ord_once_' + uniq()));
    expect(r1.grant).toBe('granted');
    const l = (await getLaunch(a.uid, app.id))!;
    expect(l.entitlement).toMatchObject({ status: 'active', source: 'polar' });
    expect((Date.parse(l.entitlement!.recheckUntil) - Date.parse(l.entitlement!.purchasedAt)) / 864e5).toBe(30);
    expect((await webhook(order('order.paid', a.uid, app.id, l.entitlement!.orderId!))).grant).toBe('duplicate');
    expect((await webhook(order('order.paid', a.uid, app.id, 'ord_x' + uniq(), { product_id: 'prod_other' }))).ignored).toContain('not-launch-product');
    expect((await webhook(order('order.paid', a.uid, app.id, 'ord_y' + uniq(), { metadata: {}, customer: {} }))).ignored).toBe('no-uid-or-app');
    expect(getSentEmails().filter((e) => e.tags?.some((t) => t.value === 'launch-paid'))).toHaveLength(1);
  });

  it('full refund ends it (runs refused); refund before paid blocks the grant; partial refund is ignored', async () => {
    const { a, app } = await readySupabase({ pay: false });
    const id = 'ord_r' + uniq();
    expect((await webhook(order('order.refunded', a.uid, app.id, id))).refund).toBe('noop');
    expect((await webhook(order('order.paid', a.uid, app.id, id))).grant).toBe('refunded');
    const id2 = 'ord_s' + uniq();
    await webhook(order('order.paid', a.uid, app.id, id2));
    expect((await webhook(order('order.refunded', a.uid, app.id, id2, { status: 'partially_refunded', refunded_amount: 500 }))).ignored).toBe('partial-refund');
    expect((await getLaunch(a.uid, app.id))!.entitlement!.status).toBe('active');
    expect((await webhook(order('order.refunded', a.uid, app.id, id2))).refund).toBe('refunded');
    const run = await post('/launch/run', { appId: app.id }, a.token);
    expect(run).toMatchObject({ status: 403, body: { code: 'refunded' } });
  });
});

describe('D: rule 1 and the daily limit', () => {
  it('refuses without payment, without consent, without the connection, and after the window', async () => {
    const unpaid = await readySupabase({ pay: false });
    expect((await post('/launch/run', { appId: unpaid.app.id }, unpaid.a.token)).body.code).toBe('no_entitlement');

    const noConsent = await readySupabase({ consent: false });
    expect((await post('/launch/run', { appId: noConsent.app.id }, noConsent.a.token)).body.code).toBe('no_consent');

    const gone = await readySupabase();
    await post('/disconnect', { provider: 'supabase' }, gone.a.token);
    expect((await post('/launch/run', { appId: gone.app.id }, gone.a.token)).body.code).toBe('not_connected');

    const late = await readySupabase();
    await runAndWait(late.a.token, late.app.id, late.a.uid);
    const l = (await getLaunch(late.a.uid, late.app.id))!;
    await launchRef(late.a.uid, late.app.id).set({ entitlement: { ...l.entitlement!, recheckUntil: new Date(Date.now() - 1000).toISOString() } }, { merge: true });
    expect((await post('/launch/run', { appId: late.app.id }, late.a.token)).body.code).toBe('window_over');
  });

  it('allows LAUNCH_RUNS_PER_DAY runs per app per day', async () => {
    const { a, app } = await readySupabase();
    await launchRef(a.uid, app.id).set({ runsByDay: { date: new Date().toISOString().slice(0, 10), count: config.launchRunsPerDay } }, { merge: true });
    const r = await post('/launch/run', { appId: app.id }, a.token);
    expect(r).toMatchObject({ status: 429, body: { code: 'daily_limit' } });
  });
});

describe('E: the attack, proof, public by choice, the prompt, rechecks, all clear', () => {
  it('end to end on Supabase', async () => {
    const { a, app, dir } = await readySupabase();
    const first = await runAndWait(a.token, app.id, a.uid);
    const scan = await getScan(first.scanId);
    expect(scan).toMatchObject({ origin: 'launch', appId: app.id, launch: { backend: 'supabase', tablesChecked: 5 } });

    // Proof: open with rows, open and empty, open but not personal. Locked tables are not reported.
    const by = Object.fromEntries(first.run.proofs.map((p) => [p.table, p]));
    expect(by.orders!.sentence).toBe('A stranger could read 1,240 records from your orders table.');
    expect(by.customers!.sentence).toBe('Your customers table is open to strangers. It is empty now, but anything saved here will be readable.');
    expect(by.posts).toMatchObject({ count: 30, personal: false });
    expect(by.invoices).toBeUndefined();
    expect(JSON.stringify(first.run)).not.toMatch(/[—–]/);

    // No prompt until every open table has an answer.
    expect(first.run.needsChoice.sort()).toEqual(['customers', 'orders', 'posts']);
    expect(first.run.prompt).toBeNull();
    expect(first.run.allClear).toBe(false);
    await post('/launch/public', { appId: app.id, table: 'orders', isPublic: false }, a.token);
    await post('/launch/public', { appId: app.id, table: 'customers', isPublic: false }, a.token);
    const chosen = await post('/launch/public', { appId: app.id, table: 'posts', isPublic: true }, a.token);
    const r1: LaunchRun = chosen.body.run;
    expect(r1.needsChoice).toEqual([]);
    expect(r1.publicTables).toEqual(['posts']);
    expect(r1.prompt).toMatch(/Change nothing else/);
    expect(r1.prompt).toContain('"orders"');
    expect(r1.prompt).toContain('"customers"');
    expect(r1.prompt).not.toContain('"posts"');
    expect(r1.promptTool).toBe('lovable');

    // Changing the tool rewrites the prompt.
    const t = await post('/launch/tool', { appId: app.id, tool: 'cursor' }, a.token);
    expect(t.body.run.prompt).toMatch(/new SQL migration file/);

    // The customer pastes the prompt; the fixture now has the fix. Check my fix.
    applyFix(dir, 'supabase-fixed');
    const second = await runAndWait(a.token, app.id, a.uid);
    const states = Object.fromEntries((second.run.status ?? []).map((s) => [s.key, s.state]));
    expect(states).toMatchObject({ 'table:orders': 'fixed', 'table:customers': 'fixed' });
    expect(second.run.kind).toBe('recheck');
    expect(second.run.allClear).toBe(true);
    expect(second.run.publicTables).toEqual(['posts']);
    const l = (await getLaunch(a.uid, app.id))!;
    expect(l.allClearAt).toBeTruthy();
    expect(getSentEmails().some((e) => e.tags?.some((tg) => tg.value === 'launch-all-clear'))).toBe(true);

    // The launch report.
    const pdf = await post('/launch/report', { appId: app.id }, a.token);
    expect(pdf.status).toBe(200);
    expect(pdf.ct).toContain('application/pdf');
    expect(Buffer.from(pdf.body).subarray(0, 4).toString()).toBe('%PDF');
  });

  it('Not yet comes with a follow up prompt; a code finding the owner marks "not a problem" stops blocking', async () => {
    const { a, app } = await readySupabase();
    await runAndWait(a.token, app.id, a.uid);
    for (const tbl of ['orders', 'customers', 'posts']) await post('/launch/public', { appId: app.id, table: tbl, isPublic: false }, a.token);
    const again = await runAndWait(a.token, app.id, a.uid);
    const notYet = (again.run.status ?? []).filter((s) => s.state === 'not_yet');
    expect(notYet.map((s) => s.key).sort()).toEqual(['table:customers', 'table:orders', 'table:posts']);
    expect(notYet[0]!.followUpPrompt).toMatch(/^My last change did not fix this yet\./);
    expect((await post('/launch/report', { appId: app.id }, a.token)).status).toBe(409);

    // A critical code finding on the latest run blocks; the owner marks it "not a problem".
    const fRef = getDb().collection('scans').doc(again.scanId).collection('findings').doc('codefinding1');
    await fRef.set({ ruleId: 'AUTH_MISSING', category: 'auth', severity: 'critical', confidence: 'high', title: 'An admin route has no login check', whyItMatters: 'x', location: { file: 'api/admin.ts' } });
    let r = (await post('/launch/refresh', { appId: app.id }, a.token)).body.run as LaunchRun;
    expect(r.issues.map((i) => i.title)).toContain('An admin route has no login check');
    const dis = await post('/findings/dismiss', { scanId: again.scanId, findingId: 'codefinding1', reason: 'Only used locally' }, a.token);
    expect(dis.status).toBe(200);
    r = (await post('/launch/refresh', { appId: app.id }, a.token)).body.run as LaunchRun;
    expect(r.issues.map((i) => i.title)).not.toContain('An admin route has no login check');
    expect(r.ownerDismissed).toContain('An admin route has no login check');
  });

  it('Nuclei live-site checks run in a Launch Check only, never in other scans', async () => {
    const calls: string[] = [];
    setNucleiRunner(async (url) => { calls.push(url); return [{ templateId: 'graphql-playground', matchedAt: `${url}/` }]; });
    try {
      const { a, app } = await readySupabase();
      const first = await runAndWait(a.token, app.id, a.uid);
      expect(calls).toEqual(['https://shop.example.com']);
      expect(first.run.issues.map((i) => i.title)).toContain('A GraphQL playground is open on your live site');
      // A normal deep scan with the same URL never runs it.
      const scanId = await createDeepScanDoc(a.uid, { supabase: true, url: 'https://shop.example.com' } as never);
      await runScanJob({ scanId });
      expect(calls).toHaveLength(1);
    } finally {
      setNucleiRunner(null);
    }
  });

  it('end to end on Lovable Cloud: tables from the repo migrations, the same count test, no Supabase connection', async () => {
    const a = await user();
    const app = await addApp(a.uid);
    await post('/connectGitHub', { repoPath: liveFixture('lovable-cloud') }, a.token);
    const prep = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(prep.body.launch.eligible).toBe(true);
    await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
    await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
    const first = await runAndWait(a.token, app.id, a.uid);
    const scan = await getScan(first.scanId);
    expect(scan?.sources).toMatchObject({ github: true, supabaseRepoRef: REF });
    expect(scan?.sources?.supabase).toBeFalsy();
    expect(scan?.launch).toMatchObject({ backend: 'supabase', tablesChecked: 5 });
    const by = Object.fromEntries(first.run.proofs.map((p) => [p.table, p]));
    expect(by.orders!.sentence).toBe('A stranger could read 1,240 records from your orders table.');
    expect(first.run.tested.database).toBe(true);
  });

  it('Lovable Cloud with no migrations in the repo: says so, and never reports all clear', async () => {
    const a = await user();
    const app = await addApp(a.uid);
    await post('/connectGitHub', { repoPath: liveFixture('lovable-cloud-no-migrations') }, a.token);
    const prep = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(prep.body.launch.eligible).toBe(true);
    await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
    await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
    const first = await runAndWait(a.token, app.id, a.uid);
    const scan = await getScan(first.scanId);
    expect(scan?.notes?.join(' ')).toMatch(/no database migrations in your repo/);
    expect(first.run.tested.database).toBe(false);
    expect(first.run.allClear).toBe(false);
    expect(first.run.proofs).toEqual([]);
  });

  it('end to end on Firebase: test mode rule and an open empty collection, then fixed', async () => {
    const a = await user();
    const app = await addApp(a.uid, { url: 'https://firebase-shop.example.com' });
    const dir = liveFixture('firebase-vulnerable');
    await post('/connectGitHub', { repoPath: dir }, a.token);
    const prep = await post('/launch/prepare', { appId: app.id }, a.token);
    expect(prep.body.launch.eligible).toBe(true);
    await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, a.token);
    await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
    const first = await runAndWait(a.token, app.id, a.uid);
    const by = Object.fromEntries(first.run.proofs.map((p) => [p.table, p]));
    expect(by.orders!.sentence).toBe('A stranger could read 320 records from your orders collection.');
    expect(by.posts!.sentence).toMatch(/posts collection is open to strangers\. It is empty now/);
    expect(by.users).toBeUndefined();
    for (const tbl of ['orders', 'posts']) await post('/launch/public', { appId: app.id, table: tbl, isPublic: false }, a.token);
    expect((await getRun(a.uid, app.id, first.scanId))!.prompt).toMatch(/firestore\.rules/);
    applyFix(dir, 'firebase-fixed');
    const second = await runAndWait(a.token, app.id, a.uid);
    expect((second.run.status ?? []).filter((s) => s.key.startsWith('table:')).every((s) => s.state === 'fixed')).toBe(true);
    expect(second.run.proofs).toEqual([]);
  });
});
