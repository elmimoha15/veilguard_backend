/**
 * Verified (pivot Phase 1) end-to-end gate — real URL scans through the real
 * worker + engine against a local target site, on the emulator:
 *   A) ownership proven with the well-known file (real fetcher, SSRF guard on)
 *   B) a leaky site (Stripe secret key in the JS) scans → issues found, public "Not currently verified"
 *   C) the site is fixed → re-scan → verified, badge "Tested …", page indexable
 *   D) a new hole ships → monitoring re-scan → public badge holds during the grace window
 *   E) after the grace window → badge + page flip to "Not currently verified", owner emailed
 *   npm run gate:verified
 * The target is self-contained (vuln-saas is left untouched).
 */
import { createServer, type Server } from 'node:http';
import { setEmailTransport, ConsoleEmailTransport } from '../shared/src/email.js';
// Never send real mail from the gate: the dev server loads the backend .env (which
// may hold a real RESEND_API_KEY) but never overrides a key that is already set.
process.env.RESEND_API_KEY = '';
setEmailTransport(new ConsoleEmailTransport());
import { createDevServer } from '../functions/src/local-server.js';
import { getDb, getScan, createScanDoc, setPlan } from '../shared/src/firestore.js';
import { enqueueMonitorScan } from '../shared/src/monitor.js';
import { getVerification, grantEntitlement, refreshVerification } from '../shared/src/verification.js';
import { getSentEmails } from '../shared/src/email.js';
import { config } from '../shared/src/config.js';
import { localQueue, waitForTerminal } from './harness.js';
import { authedClient } from './client.js';
import type { RegistryApp } from '../shared/src/types.js';

const results: { id: string; label: string; pass: boolean; detail: string }[] = [];
const record = (id: string, label: string, pass: boolean, detail: string) => results.push({ id, label, pass, detail });

// ---- the target site: toggles between leaky and clean, serves the ownership file ----
let leaky = true;
let token = '';
const LEAK = 'const k = "sk_live_51HxQa2KZ9vYtR8mN3pL7wE4sD6fG1hJ0kU5iO8yT2rX9cV"; console.log(k);';
function startTarget(): Promise<{ server: Server; url: string }> {
  return new Promise((done) => {
    const server = createServer((req, res) => {
      if (req.url === '/.well-known/veilguard.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); return void res.end(token); }
      if (req.url === '/app.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return void res.end(leaky ? LEAK : 'console.log("hi");'); }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><head><title>Shop</title><script src="/app.js"></script></head><body>Shop</body></html>');
    });
    server.listen(0, '127.0.0.1', () => {
      const a = server.address();
      done({ server, url: `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}` });
    });
  });
}

let api: Server;
let baseUrl = '';
async function call(method: 'GET' | 'POST', path: string, body?: unknown, auth?: string) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* svg */ }
  return { status: res.status, json, text, robots: res.headers.get('x-robots-tag') };
}

async function main() {
  if (!config.allowPrivateTargets) throw new Error('run with ALLOW_PRIVATE_TARGETS=1 (npm run gate:verified)');
  const queue = localQueue();
  await new Promise<void>((done) => {
    api = createDevServer().listen(0, '127.0.0.1', () => {
      const a = api.address();
      baseUrl = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`;
      done();
    });
  });
  await getScan('warmup');
  const target = await startTarget();
  const owner = await authedClient(`vgate-${Date.now()}@test.dev`, 'password123', 'free');
  await call('POST', '/me', {}, owner.token);
  const app: RegistryApp = { id: `gate${Date.now()}`, name: 'Gate Shop', url: target.url, createdAt: new Date().toISOString() };
  await getDb().collection('users').doc(owner.uid).set({ apps: [app] }, { merge: true });

  const scan = async (origin: 'user' | 'monitor') => {
    const id = origin === 'monitor'
      ? await enqueueMonitorScan(owner.uid, app, queue)
      : await createScanDoc({ type: 'url', value: target.url }, owner.uid);
    if (!id) throw new Error(`${origin} scan was not enqueued`);
    if (origin === 'user') await queue.enqueue({ scanId: id });
    const done = await waitForTerminal(id, 120_000);
    // The worker's post-scan refresh runs right after `done`; wait for it to land.
    for (let i = 0; i < 50; i++) {
      const v = await getVerification(owner.uid, app.id);
      if (v?.lastScanIds?.outside === id) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    return done;
  };

  let slug = '';
  try {
    // A) ownership via the real fetcher
    const start = await call('POST', '/verification/start', { appId: app.id }, owner.token);
    slug = start.json.slug;
    token = start.json.ownershipToken;
    const own = await call('POST', '/verification/ownership/check', { appId: app.id }, owner.token);
    await grantEntitlement(owner.uid, app, { source: 'manual' });
    record('A', 'ownership proven with the well-known file', own.json?.ok === true && own.json?.method === 'wellknown', `ok=${own.json?.ok}, method=${own.json?.method}`);

    // B) leaky site
    leaky = true;
    const s1 = await scan('user');
    let v = (await getVerification(owner.uid, app.id))!;
    let pub = await call('GET', `/public/verification/${slug}`);
    let badge = await call('GET', `/badge/${slug}.svg`);
    record('B', 'leaky site: issues found, public "Not currently verified"',
      s1.counts?.critical === 1 && v.status === 'issues_found' && pub.json?.status === 'not_verified' && badge.text.includes('Not currently verified') && pub.robots === 'noindex',
      `grade=${s1.grade}, status=${v.status}, public=${pub.json?.status}, robots=${pub.robots}`);

    // C) fixed site
    leaky = false;
    const s2 = await scan('user');
    v = (await getVerification(owner.uid, app.id))!;
    pub = await call('GET', `/public/verification/${slug}`);
    badge = await call('GET', `/badge/${slug}.svg`);
    record('C', 'fixed site: verified, badge "Tested", page indexable',
      v.status === 'verified' && pub.json?.status === 'verified' && pub.json?.indexable === true && pub.robots === null && badge.text.includes('Tested') && pub.json?.scope === 'From the outside',
      `grade=${s2.grade}, status=${v.status}, public=${pub.json?.status}, scope=${pub.json?.scope}, indexable=${pub.json?.indexable}`);

    // D) new hole, monitoring re-scan (paid plan needed for monitoring)
    await setPlan(owner.uid, 'guard');
    leaky = true;
    const before = getSentEmails().length;
    await scan('monitor');
    v = (await getVerification(owner.uid, app.id))!;
    badge = await call('GET', `/badge/${slug}.svg`);
    const issuesMail = getSentEmails().slice(before).some((e) => e.tags?.some((t) => t.value === 'verification-issues'));
    record('D', 'new hole via monitoring: owner emailed, public badge holds during grace',
      v.status === 'issues_found' && v.publicStatus === 'verified' && !!v.graceUntil && badge.text.includes('Tested') && issuesMail,
      `status=${v.status}, public=${v.publicStatus}, graceUntil=${v.graceUntil}, emailed=${issuesMail}`);

    // E) grace over
    await refreshVerification(owner.uid, app.id, Date.now() + (config.verificationGraceHours + 1) * 3600_000);
    pub = await call('GET', `/public/verification/${slug}`);
    badge = await call('GET', `/badge/${slug}.svg`);
    const lapsedMail = getSentEmails().slice(before).some((e) => e.tags?.some((t) => t.value === 'verification-lapsed'));
    record('E', 'after the grace window: badge flips to "Not currently verified"',
      pub.json?.status === 'not_verified' && badge.text.includes('Not currently verified') && pub.robots === 'noindex' && lapsedMail,
      `public=${pub.json?.status}, robots=${pub.robots}, lapse emailed=${lapsedMail}`);
  } catch (e) {
    record('X', 'gate run', false, (e as Error).stack ?? String(e));
  } finally {
    await owner.close();
    await new Promise<void>((r) => target.server.close(() => r()));
    await new Promise<void>((r) => api.close(() => r()));
  }

  const green = '\x1b[32m', red = '\x1b[31m', reset = '\x1b[0m';
  console.log('\n══════════════ GATE RESULTS (Verified) ══════════════');
  for (const r of results) {
    console.log(`  ${r.id})  ${r.pass ? green + 'PASS' : red + 'FAIL'}${reset}  ${r.label}`);
    console.log(`         ${r.detail}`);
  }
  const allPass = results.length > 0 && results.every((r) => r.pass);
  console.log('══════════════════════════════════════════════════════');
  console.log(allPass ? `${green}  ALL GATES PASS ✓${reset}\n` : `${red}  SOME GATES FAILED ✗${reset}\n`);
  process.exit(allPass ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
