/**
 * Verified (pivot Phase 1) — emulator integration: Firestore rules, the owner
 * flow over HTTP, ownership proof (mocked DNS/HTTP), Polar order.paid/refunded,
 * the grace window, scope label, dismissal gaming, the daily sweep (ownership
 * re-check, upkeep warning, staleness), the public endpoint (no leaks, noindex)
 * and the badge. Scans are seeded directly so the state machine is exercised
 * deterministically; the end-to-end engine path is covered by test/verified-gate.ts.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import type { Server } from 'node:http';
import { createServer } from 'node:http';
import { Webhook } from 'standardwebhooks';
import { doc, getDoc, setDoc, updateDoc } from 'firebase/firestore';
import type { Polar } from '@polar-sh/sdk';
import { createDevServer } from '../functions/src/local-server.js';
import { getDb, getScan, setPlan } from '../shared/src/firestore.js';
import { fpKey } from '../shared/src/dismissals.js';
import { setPolarClient } from '../shared/src/polar.js';
import { getSentEmails, resetSentEmails } from '../shared/src/email.js';
import { config } from '../shared/src/config.js';
import { getVerification, refreshVerification, type VerificationDoc } from '../shared/src/verification.js';
import { setOwnershipDeps, checkHostProof } from '../functions/src/verificationOwnership.js';
import { sweepVerifications } from '../functions/src/verificationSweep.js';
import { localQueue } from './harness.js';
import { authedClient, isPermissionDenied, type AuthedClientHandle } from './client.js';
import type { RegistryApp } from '../shared/src/types.js';

const SECRET = 'test-polar-secret-verified';
const PRODUCT = 'prod_verified';
const H = 3600_000;
const D = 24 * H;
let server: Server;
let baseUrl: string;
let m = 0;
const email = () => `ver-${Date.now()}-${++m}@test.dev`;
const uniq = () => `${Date.now()}${++m}`;

async function post(path: string, body: unknown, token?: string) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
}
async function get(path: string) {
  const res = await fetch(`${baseUrl}${path}`);
  const text = await res.text();
  let body: any = text;
  try { body = JSON.parse(text); } catch { /* svg */ }
  return { status: res.status, headers: res.headers, body };
}
function polarHeaders(body: string, id: string): Record<string, string> {
  const wh = new Webhook(Buffer.from(SECRET, 'utf-8').toString('base64'));
  const ts = new Date();
  return { 'content-type': 'application/json', 'webhook-id': id, 'webhook-timestamp': Math.floor(ts.getTime() / 1000).toString(), 'webhook-signature': wh.sign(id, ts, body) };
}
async function webhook(payload: unknown, id = `msg_${uniq()}`) {
  const body = JSON.stringify(payload);
  const res = await fetch(`${baseUrl}/polarWebhook`, { method: 'POST', headers: polarHeaders(body, id), body });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
}
const order = (type: 'order.paid' | 'order.refunded', uid: string, appId: string, orderId: string, over: Record<string, unknown> = {}) => ({
  type,
  data: { id: orderId, status: type === 'order.paid' ? 'paid' : 'refunded', product_id: PRODUCT, total_amount: 9900, refunded_amount: type === 'order.paid' ? 0 : 9900, created_at: new Date().toISOString(), customer: { external_id: uid }, metadata: { uid, appId, kind: 'verified' }, ...over },
});

/* ---- seeding ---- */
const setApps = (uid: string, apps: RegistryApp[]) => getDb().collection('users').doc(uid).set({ apps }, { merge: true });
type SeedFinding = { severity: string; confidence?: string; ruleId?: string; title?: string; dismissed?: boolean; goodToHave?: boolean };
async function seedScan(uid: string, opts: { url?: string; deep?: { repo: string; supabase?: boolean; url?: string }; findings?: SeedFinding[]; finishedAt?: number }): Promise<string> {
  const id = `seed${uniq()}`;
  const finished = new Date(opts.finishedAt ?? Date.now()).toISOString();
  const scan = opts.deep
    ? { id, type: 'deep', target: { type: 'repo', value: opts.deep.repo }, sources: { github: true, githubRepo: opts.deep.repo, supabase: opts.deep.supabase, url: opts.deep.url } }
    : { id, type: 'url', target: { type: 'url', value: opts.url } };
  await getDb().collection('scans').doc(id).set({ ...scan, ownerUid: uid, status: 'done', grade: 'A', score: 100, createdAt: finished, finishedAt: finished });
  for (const [i, f] of (opts.findings ?? []).entries()) {
    const fin = { ruleId: f.ruleId ?? `RULE_${i}`, category: 'secrets', severity: f.severity, confidence: f.confidence ?? 'high', title: f.title ?? `Finding ${i}`, whyItMatters: 'x', location: { url: opts.url ?? 'x', file: `f${i}.ts` } };
    await getDb().collection('scans').doc(id).collection('findings').doc(`f${i}`).set({ ...fin, fpKey: fpKey(fin as never), ...(f.dismissed ? { dismissed: true } : {}), ...(f.goodToHave ? { goodToHave: true } : {}) });
  }
  return id;
}

/* ---- ownership mocks ---- */
let proofOnSite = new Map<string, string>(); // origin → token served in the meta tag
function mockOwnership() {
  setOwnershipDeps({
    resolveTxt: async () => { throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); },
    fetchText: async (url) => {
      const origin = new URL(url).origin;
      const tok = proofOnSite.get(origin);
      return tok && new URL(url).pathname === '/' ? `<html><head><meta name="veilguard-verification" content="${tok}"></head></html>` : null;
    },
  });
}

/** A signed-in owner with one URL app, verification started, ownership proven, Verified paid. */
async function verifiedOwner(opts: { plan?: 'free' | 'guard'; clean?: boolean } = {}) {
  const a = await authedClient(email(), 'password123', opts.plan ?? 'free');
  await post('/me', {}, a.token);
  const host = `shop${uniq()}.example.com`;
  const app: RegistryApp = { id: `app${uniq()}`, name: 'Shop', url: host, createdAt: new Date().toISOString() };
  await setApps(a.uid, [app]);
  const start = await post('/verification/start', { appId: app.id }, a.token);
  proofOnSite.set(`https://${host}`, start.body.ownershipToken);
  await post('/verification/ownership/check', { appId: app.id }, a.token);
  await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`));
  if (opts.clean !== false) {
    await seedScan(a.uid, { url: host, findings: [{ severity: 'low' }] });
    await refreshVerification(a.uid, app.id);
  }
  const v = (await getVerification(a.uid, app.id))!;
  return { a, app, host, v };
}

const fakePolar = { checkouts: { create: async (args: { metadata?: Record<string, unknown>; products?: string[] }) => { lastCheckout = args; return { url: 'https://sandbox.polar.sh/checkout/x' }; } } } as unknown as Polar;
let lastCheckout: { metadata?: Record<string, unknown>; products?: string[] } = {};

const handles: AuthedClientHandle[] = [];
beforeAll(async () => {
  process.env.POLAR_ACCESS_TOKEN = 'test-token';
  process.env.POLAR_WEBHOOK_SECRET = SECRET;
  process.env.VERIFIED_PRODUCT = PRODUCT;
  setPolarClient(fakePolar);
  mockOwnership();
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
  delete process.env.POLAR_ACCESS_TOKEN; delete process.env.POLAR_WEBHOOK_SECRET; delete process.env.VERIFIED_PRODUCT;
  setPolarClient(null);
  setOwnershipDeps(null);
  await Promise.all(handles.map((h) => h.close()));
  await new Promise<void>((r) => server.close(() => r()));
});
beforeEach(() => resetSentEmails());
const track = <T extends { a: AuthedClientHandle }>(x: T) => { handles.push(x.a); return x; };

describe('A: Firestore rules', () => {
  it('owner can read its verification; nobody can write it; slugs are server-only', async () => {
    const { a, app, v } = track(await verifiedOwner());
    const snap = await getDoc(doc(a.db, 'verifications', `${a.uid}__${app.id}`));
    expect(snap.exists()).toBe(true);
    const deny = async (fn: () => Promise<unknown>) => { try { await fn(); return false; } catch (e) { return isPermissionDenied(e); } };
    expect(await deny(() => updateDoc(doc(a.db, 'verifications', `${a.uid}__${app.id}`), { status: 'verified' }))).toBe(true);
    expect(await deny(() => setDoc(doc(a.db, 'verifications', `${a.uid}__other`), { uid: a.uid, status: 'verified' }))).toBe(true);
    expect(await deny(() => getDoc(doc(a.db, 'verificationSlugs', v.slug)))).toBe(true);
    const b = await authedClient(email(), 'password123', 'free');
    handles.push(b);
    expect(await deny(() => getDoc(doc(b.db, 'verifications', `${a.uid}__${app.id}`)))).toBe(true);
    expect(await deny(() => getDoc(doc(b.db, 'verifications', `${a.uid}__not-created-yet`)))).toBe(true);
    // The owner's listener can start before the server creates the doc.
    expect((await getDoc(doc(a.db, 'verifications', `${a.uid}__not-created-yet`))).exists()).toBe(false);
  });
});

describe('B: owner flow + ownership proof', () => {
  it('start → no_ownership; failed check keeps it; meta tag proves it; then no_entitlement', async () => {
    const a = await authedClient(email(), 'password123', 'free');
    handles.push(a);
    await post('/me', {}, a.token);
    const host = `flow${uniq()}.example.com`;
    const app: RegistryApp = { id: `app${uniq()}`, name: 'Flow', url: host, createdAt: new Date().toISOString() };
    await setApps(a.uid, [app]);
    const s = await post('/verification/start', { appId: app.id }, a.token);
    expect(s.status).toBe(200);
    expect(s.body).toMatchObject({ status: 'unverified', reason: 'no_ownership', publicStatus: 'not_verified' });
    expect(s.body.proof).toMatchObject({ kind: 'host', subject: host, dnsName: `_veilguard.${host}` });
    expect(s.body.proof.metaTag).toContain(s.body.ownershipToken);
    expect(s.body.refundedOrderIds).toBeUndefined();

    const fail = await post('/verification/ownership/check', { appId: app.id }, a.token);
    expect(fail.body.ok).toBe(false);
    proofOnSite.set(`https://${host}`, s.body.ownershipToken);
    const ok = await post('/verification/ownership/check', { appId: app.id }, a.token);
    expect(ok.body).toMatchObject({ ok: true, method: 'meta' });
    expect(ok.body.verification).toMatchObject({ status: 'unverified', reason: 'no_entitlement' });
  });

  it('DNS TXT and the well-known file also prove ownership', async () => {
    setOwnershipDeps({ resolveTxt: async (h) => (h.startsWith('_veilguard.') ? [['veilguard-verification=', 'tok1']] : []), fetchText: async () => null });
    expect(await checkHostProof('d.example.com', 'd.example.com', 'tok1')).toEqual({ ok: true, method: 'dns' });
    setOwnershipDeps({ resolveTxt: async () => [], fetchText: async (u) => (u.endsWith('/.well-known/veilguard.txt') ? 'tok2\n' : '<html></html>') });
    expect(await checkHostProof('w.example.com', 'w.example.com', 'tok2')).toEqual({ ok: true, method: 'wellknown' });
    mockOwnership();
  });

  it('the real fetcher refuses private targets (SSRF guard)', async () => {
    if (config.allowPrivateTargets) return; // dev box opted in to private targets
    setOwnershipDeps({ resolveTxt: async () => [] }); // real fetchText
    const local = createServer((_q, r) => { r.writeHead(200); r.end('<meta name="veilguard-verification" content="tok3">'); });
    await new Promise<void>((d) => local.listen(0, '127.0.0.1', () => d()));
    const ad = local.address();
    const url = `http://127.0.0.1:${typeof ad === 'object' && ad ? ad.port : 0}`;
    expect(await checkHostProof(url, '127.0.0.1', 'tok3')).toEqual({ ok: false });
    await new Promise<void>((d) => local.close(() => d()));
    mockOwnership();
  });

  it('checkout carries uid + appId, and 503s when the product is not configured', async () => {
    const { a, app } = track(await verifiedOwner());
    const r = await post('/verification/checkout', { appId: app.id }, a.token);
    expect(r.status).toBe(200);
    expect(lastCheckout.metadata).toMatchObject({ uid: a.uid, appId: app.id, kind: 'verified' });
    expect(lastCheckout.products).toEqual([PRODUCT]);
    delete process.env.VERIFIED_PRODUCT;
    expect((await post('/verification/checkout', { appId: app.id }, a.token)).status).toBe(503);
    process.env.VERIFIED_PRODUCT = PRODUCT;
    expect((await post('/verification/checkout', { appId: 'nope' }, a.token)).status).toBe(404);
  });
});

describe('C: Polar order.paid / order.refunded', () => {
  it('paid grants a 90-day entitlement; a replayed order is a duplicate; other products are ignored', async () => {
    const { a, app, v } = track(await verifiedOwner());
    expect(v.entitlement?.source).toBe('polar');
    const days = (Date.parse(v.entitlement!.includedUntil) - Date.parse(v.entitlement!.grantedAt)) / D;
    expect(days).toBe(90);
    const again = await webhook(order('order.paid', a.uid, app.id, v.entitlement!.orderId!));
    expect(again.body.grant).toBe('duplicate');
    const other = await webhook(order('order.paid', a.uid, app.id, `ord_${uniq()}`, { product_id: 'prod_other' }));
    expect(other.body.ignored).toContain('not-verified-product');
  });

  it('a full refund revokes immediately (public lapses, no grace) and is idempotent; a late paid replay is not re-granted', async () => {
    const { a, app, v } = track(await verifiedOwner());
    expect(v.publicStatus).toBe('verified');
    const orderId = v.entitlement!.orderId!;
    const r1 = await webhook(order('order.refunded', a.uid, app.id, orderId));
    expect(r1.body.refund).toBe('revoked');
    const after = (await getVerification(a.uid, app.id))!;
    expect(after.entitlement).toBeNull();
    expect(after).toMatchObject({ status: 'unverified', reason: 'no_entitlement', publicStatus: 'not_verified' });
    expect(getSentEmails().some((e) => e.tags?.some((t) => t.value === 'verification-lapsed'))).toBe(true);
    const r2 = await webhook(order('order.refunded', a.uid, app.id, orderId));
    expect(r2.body.refund).toBe('noop');
    const late = await webhook(order('order.paid', a.uid, app.id, orderId));
    expect(late.body.grant).toBe('refunded');
    expect((await getVerification(a.uid, app.id))!.entitlement).toBeNull();
  });

  it('a partial refund keeps the entitlement', async () => {
    const { a, app, v } = track(await verifiedOwner());
    const r = await webhook(order('order.refunded', a.uid, app.id, v.entitlement!.orderId!, { status: 'partially_refunded', refunded_amount: 1000 }));
    expect(r.body.ignored).toBe('partial-refund');
    expect((await getVerification(a.uid, app.id))!.entitlement?.orderId).toBe(v.entitlement!.orderId);
  });

  it('honours VERIFIED_INCLUDED_DAYS', async () => {
    process.env.VERIFIED_INCLUDED_DAYS = '10';
    try {
      const { v } = track(await verifiedOwner());
      expect((Date.parse(v.entitlement!.includedUntil) - Date.parse(v.entitlement!.grantedAt)) / D).toBe(10);
    } finally { delete process.env.VERIFIED_INCLUDED_DAYS; }
  });
});

describe('D: grace window, wording, scope, dismissals', () => {
  it('a new blocking finding emails at once, keeps the public badge for 72h, then reads "Not currently verified"', async () => {
    const { a, app, host, v } = track(await verifiedOwner());
    expect(v.status).toBe('verified');
    resetSentEmails();
    await seedScan(a.uid, { url: host, findings: [{ severity: 'critical' }] });
    const now = Date.now();
    const during = (await refreshVerification(a.uid, app.id, now))!;
    expect(during).toMatchObject({ status: 'issues_found', publicStatus: 'verified', blocking: 1 });
    expect(Date.parse(during.graceUntil!) - now).toBe(72 * H);
    expect(getSentEmails().filter((e) => e.tags?.some((t) => t.value === 'verification-issues'))).toHaveLength(1);
    const badge = await get(`/badge/${v.slug}.svg`);
    expect(badge.body).toContain('Tested');
    // A refresh inside the window does not email again.
    await refreshVerification(a.uid, app.id, now + 10 * H);
    expect(getSentEmails().filter((e) => e.tags?.some((t) => t.value === 'verification-issues'))).toHaveLength(1);

    const after = (await refreshVerification(a.uid, app.id, now + 73 * H))!;
    expect(after).toMatchObject({ publicStatus: 'not_verified', graceUntil: null });
    expect(getSentEmails().some((e) => e.tags?.some((t) => t.value === 'verification-lapsed'))).toBe(true);
    const pub = await get(`/public/verification/${v.slug}`);
    expect(pub.body.status).toBe('not_verified');
    expect(JSON.stringify(pub.body)).not.toMatch(/issues?[ _]found/i);
    expect((await get(`/badge/${v.slug}.svg`)).body).toContain('Not currently verified');
  });

  it('an unapproved owner dismissal still blocks; an approved one clears it', async () => {
    const { a, app, host } = track(await verifiedOwner({ clean: false }));
    const scanId = await seedScan(a.uid, { url: host, findings: [{ severity: 'critical', dismissed: true, title: 'Leaked key' }] });
    expect((await refreshVerification(a.uid, app.id))!.status).toBe('issues_found');
    const f = (await getDb().collection('scans').doc(scanId).collection('findings').doc('f0').get()).data()!;
    await getDb().collection('appDismissals').doc(`${a.uid}__host:${host}`).set({ uid: a.uid, keys: { [f.fpKey]: { approved: true } } }, { merge: true });
    expect((await refreshVerification(a.uid, app.id))!.status).toBe('verified');
  });

  it('scope label: URL only is "outside"; a deep scan adds code and database', async () => {
    const { a, app, host, v } = track(await verifiedOwner());
    let pub = await get(`/public/verification/${v.slug}`);
    expect(pub.body).toMatchObject({ lenses: ['outside'], scope: 'From the outside', outsideOnly: true });
    await setApps(a.uid, [{ ...app, githubRepo: 'me/shop' }]);
    await seedScan(a.uid, { deep: { repo: 'me/shop', supabase: true, url: host } });
    await refreshVerification(a.uid, app.id);
    pub = await get(`/public/verification/${v.slug}`);
    expect(pub.body).toMatchObject({ lenses: ['outside', 'code', 'database'], scope: 'From the outside, code and database', outsideOnly: false });
  });
});

describe('E: public endpoint + badge + indexing', () => {
  it('exposes only the safe projection, never findings', async () => {
    const { a, app, host, v } = track(await verifiedOwner());
    await seedScan(a.uid, { url: host, findings: [{ severity: 'critical', title: 'SECRET_TITLE_SHOULD_NOT_LEAK' }] });
    await refreshVerification(a.uid, app.id);
    const pub = await get(`/public/verification/${v.slug}`);
    expect(Object.keys(pub.body).sort()).toEqual(['appName', 'checks', 'displayName', 'indexable', 'lenses', 'outsideOnly', 'scope', 'slug', 'status', 'testedAt', 'verifiedSince'].sort());
    expect(JSON.stringify(pub.body)).not.toContain('SECRET_TITLE_SHOULD_NOT_LEAK');
    expect(JSON.stringify(pub.body)).not.toContain(v.ownershipToken);
  });

  it('indexable only while verified: verified has no noindex, every other state sends noindex', async () => {
    const { a, app, v } = track(await verifiedOwner());
    let pub = await get(`/public/verification/${v.slug}`);
    expect(pub.body).toMatchObject({ status: 'verified', indexable: true });
    expect(pub.headers.get('x-robots-tag')).toBeNull();
    expect((await get(`/badge/${v.slug}.svg`)).headers.get('x-robots-tag')).toBe('noindex');

    await getDb().collection('verifications').doc(`${a.uid}__${app.id}`).set({ entitlement: { source: 'manual', grantedAt: new Date(Date.now() - 100 * D).toISOString(), includedUntil: new Date(Date.now() - D).toISOString() } }, { merge: true });
    await refreshVerification(a.uid, app.id);
    pub = await get(`/public/verification/${v.slug}`);
    expect(pub.body).toMatchObject({ status: 'expired', indexable: false });
    expect(pub.headers.get('x-robots-tag')).toBe('noindex');
    expect((await get(`/badge/${v.slug}.svg`)).body).toContain('Verification expired');

    const hide = await post('/verification/settings', { appId: app.id, public: false }, a.token);
    expect(hide.status).toBe(200);
    expect((await get(`/public/verification/${v.slug}`)).status).toBe(404);
    expect((await get(`/badge/${v.slug}.svg`)).body).toContain('Not currently verified');
    expect((await get('/public/verification/no-such-slug')).status).toBe(404);
  });

  it('a paid plan keeps the badge live past the included period', async () => {
    const { a, app } = track(await verifiedOwner({ plan: 'guard' }));
    await getDb().collection('verifications').doc(`${a.uid}__${app.id}`).set({ entitlement: { source: 'manual', grantedAt: new Date(Date.now() - 100 * D).toISOString(), includedUntil: new Date(Date.now() - D).toISOString() } }, { merge: true });
    expect((await refreshVerification(a.uid, app.id))!.status).toBe('verified');
    await setPlan(a.uid, 'free');
    expect((await refreshVerification(a.uid, app.id))!.status).toBe('expired');
  });
});

describe('F: daily sweep', () => {
  it('ownership re-check: one failure warns, the second lapses; success resets', async () => {
    const { a, app, host } = track(await verifiedOwner());
    const token = proofOnSite.get(`https://${host}`)!;
    proofOnSite.delete(`https://${host}`);
    await sweepVerifications(localQueue());
    let d = (await getVerification(a.uid, app.id))!;
    expect(d.ownership?.failures).toBe(1);
    expect(d.publicStatus).toBe('verified');
    expect(getSentEmails().filter((e) => e.tags?.some((t) => t.value === 'verification-ownership'))).toHaveLength(1);

    proofOnSite.set(`https://${host}`, token);
    await sweepVerifications(localQueue());
    expect((await getVerification(a.uid, app.id))!.ownership?.failures).toBe(0);

    proofOnSite.delete(`https://${host}`);
    await sweepVerifications(localQueue());
    await sweepVerifications(localQueue());
    d = (await getVerification(a.uid, app.id))!;
    expect(d.ownership).toBeNull();
    expect(d).toMatchObject({ status: 'unverified', reason: 'no_ownership', publicStatus: 'not_verified' });
    expect(getSentEmails().some((e) => e.tags?.some((t) => t.value === 'verification-lapsed'))).toBe(true);
  });

  it('warns once before the included period ends on a free account', async () => {
    const { a, app } = track(await verifiedOwner());
    const until = new Date(Date.now() + 3 * D).toISOString();
    await getDb().collection('verifications').doc(`${a.uid}__${app.id}`).set({ entitlement: { source: 'manual', grantedAt: new Date().toISOString(), includedUntil: until } }, { merge: true });
    await sweepVerifications(localQueue());
    await sweepVerifications(localQueue());
    const warns = getSentEmails().filter((e) => e.tags?.some((t) => t.value === 'verification-upkeep') && (e.meta as { includedUntil?: string })?.includedUntil === until);
    expect(warns).toHaveLength(1);
  });

  it('a stale test lapses to expired', async () => {
    const { a, app } = track(await verifiedOwner({ clean: false }));
    const host = (await getVerification(a.uid, app.id))!.displayName;
    await seedScan(a.uid, { url: host, finishedAt: Date.now() - 31 * D });
    const d = (await refreshVerification(a.uid, app.id))!;
    expect(d).toMatchObject({ status: 'expired', reason: 'stale' });
  });
});

export type { VerificationDoc };
