/**
 * Launch Check end-to-end gate — real API, real worker + engine, real look at a
 * live (local) app, on the emulator with a mock Supabase connection:
 *   A) eligible: the live app's Supabase project matches the connected one
 *   B) consent stored, Launch Check granted (as scripts/launch-grant.ts does)
 *   C) attack succeeds: proof with counts (open with rows, open and empty)
 *   D) "public by choice" answered → ONE prompt generated
 *   E) fix applied in the fixture → "Check my fix" shows Fixed
 *   F) all clear → launch report PDF generated
 *   npm run gate:launch
 */
import { createServer, type Server } from 'node:http';
import { mkdtempSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setEmailTransport, ConsoleEmailTransport } from '../shared/src/email.js';
// Never send real mail or call Claude from the gate: the dev server loads the
// backend .env, but never overrides a key that is already set.
process.env.RESEND_API_KEY = '';
process.env.ANTHROPIC_API_KEY = '';
setEmailTransport(new ConsoleEmailTransport());
import { createDevServer } from '../functions/src/local-server.js';
import { getDb, getScan } from '../shared/src/firestore.js';
import { config } from '../shared/src/config.js';
import { grantLaunch, getLaunch, getRun, type LaunchRun } from '../shared/src/launch.js';
import { waitForTerminal, sleep } from './harness.js';
import { authedClient } from './client.js';
import type { RegistryApp } from '../shared/src/types.js';

const REF = 'abcdefghijklmnopqrst';
const results: { id: string; label: string; pass: boolean; detail: string }[] = [];
const record = (id: string, label: string, pass: boolean, detail: string) => results.push({ id, label, pass, detail });

/** The customer's live app: ships its Supabase project URL in the bundle (no key, so the free-scan probe stays offline). */
function startSite(): Promise<{ server: Server; url: string }> {
  return new Promise((done) => {
    const server = createServer((req, res) => {
      if (req.url === '/app.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return void res.end(`const supabaseUrl = "https://${REF}.supabase.co";`); }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><head><title>Shop</title><script src="/app.js"></script></head><body>Shop</body></html>');
    });
    server.listen(0, '127.0.0.1', () => {
      const a = server.address();
      done({ server, url: `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}` });
    });
  });
}

let baseUrl = '';
async function post(path: string, body: unknown, token: string) {
  const res = await fetch(`${baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify(body) });
  const ct = res.headers.get('content-type') ?? '';
  return { status: res.status, ct, body: (ct.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer())) as any };
}

async function main() {
  if (!config.allowPrivateTargets) throw new Error('run with ALLOW_PRIVATE_TARGETS=1 (npm run gate:launch)');
  const api: Server = await new Promise((done) => {
    const s = createDevServer().listen(0, '127.0.0.1', () => {
      const a = s.address();
      baseUrl = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`;
      done(s);
    });
  });
  await getScan('warmup');
  const site = await startSite();
  const fixture = mkdtempSync(join(tmpdir(), 'vg-launch-gate-'));
  cpSync(resolve('test-fixtures/launch-app/supabase-vulnerable'), fixture, { recursive: true });
  const owner = await authedClient(`lgate-${Date.now()}@test.dev`, 'password123', 'free');
  await post('/me', {}, owner.token);
  const app: RegistryApp = { id: `gate${Date.now()}`, name: 'Gate Shop', url: site.url, createdAt: new Date().toISOString() };
  await getDb().collection('users').doc(owner.uid).set({ apps: [app], onboarding: { builtWith: ['Bolt'] } }, { merge: true });

  const run = async (): Promise<{ scanId: string; run: LaunchRun }> => {
    const r = await post('/launch/run', { appId: app.id }, owner.token);
    if (r.status !== 202) throw new Error(`run refused: ${r.status} ${JSON.stringify(r.body)}`);
    await waitForTerminal(r.body.scanId, 120_000);
    for (let i = 0; i < 100; i++) {
      const got = await getRun(owner.uid, app.id, r.body.scanId);
      if (got) return { scanId: r.body.scanId, run: got };
      await sleep(100);
    }
    throw new Error('no run result');
  };

  try {
    // A) eligibility through the real look at the live app
    await post('/connectSupabase', { policiesPath: fixture, projectRef: REF }, owner.token);
    const prep = await post('/launch/prepare', { appId: app.id }, owner.token);
    record('A', 'eligible: live app project matches the connection', prep.body.launch?.eligible === true && prep.body.launch?.backend === 'supabase', `eligible=${prep.body.launch?.eligible}, backend=${prep.body.launch?.backend}, reason=${prep.body.launch?.ineligibleReason}`);

    // B) consent + grant
    const c = await post('/launch/consent', { appId: app.id, ownsApp: true, authorizeTesting: true, textVersion: prep.body.consentVersion }, owner.token);
    const g = await grantLaunch(owner.uid, app, { source: 'manual' });
    record('B', 'consent stored, Launch Check granted', c.status === 200 && g === 'granted', `consent=${c.status}, grant=${g}`);

    // C) the attack
    const first = await run();
    const by = Object.fromEntries(first.run.proofs.map((p) => [p.table, p]));
    record('C', 'attack succeeds with proof (counts only)',
      by.orders?.count === 1240 && by.customers?.empty === true && !by.invoices,
      first.run.proofs.map((p) => p.sentence).join(' | '));

    // D) public by choice → prompt
    for (const t of ['orders', 'customers']) await post('/launch/public', { appId: app.id, table: t, isPublic: false }, owner.token);
    const d = await post('/launch/public', { appId: app.id, table: 'posts', isPublic: true }, owner.token);
    const prompt: string = d.body.run?.prompt ?? '';
    record('D', 'one prompt for Bolt after every open table has an answer',
      /Change nothing else/.test(prompt) && prompt.includes('"orders"') && !prompt.includes('"posts"') && d.body.run?.promptTool === 'bolt',
      `${prompt.split('\n').length} lines, tool=${d.body.run?.promptTool}`);

    // E) fix applied in the fixture → recheck
    cpSync(resolve('test-fixtures/launch-app/supabase-fixed'), fixture, { recursive: true, force: true });
    const second = await run();
    const states = (second.run.status ?? []).map((s) => `${s.key}=${s.state}`).join(', ');
    record('E', 'Check my fix shows Fixed', (second.run.status ?? []).every((s) => s.state === 'fixed') && (second.run.status ?? []).length === 2, states);

    // F) all clear + report
    const l = await getLaunch(owner.uid, app.id);
    const pdf = await post('/launch/report', { appId: app.id }, owner.token);
    record('F', 'all clear and the launch report PDF',
      second.run.allClear && !!l?.allClearAt && pdf.status === 200 && Buffer.isBuffer(pdf.body) && pdf.body.subarray(0, 4).toString() === '%PDF',
      `allClear=${second.run.allClear}, report=${pdf.status} ${pdf.ct}, ${Buffer.isBuffer(pdf.body) ? pdf.body.length : 0} bytes`);
  } catch (e) {
    record('X', 'gate run', false, (e as Error).stack ?? String(e));
  } finally {
    await owner.close();
    rmSync(fixture, { recursive: true, force: true });
    await new Promise<void>((r) => site.server.close(() => r()));
    await new Promise<void>((r) => api.close(() => r()));
  }

  const green = '\x1b[32m', red = '\x1b[31m', reset = '\x1b[0m';
  console.log('\n══════════════ GATE RESULTS (Launch Check) ══════════════');
  for (const r of results) {
    console.log(`  ${r.id})  ${r.pass ? green + 'PASS' : red + 'FAIL'}${reset}  ${r.label}`);
    console.log(`         ${r.detail}`);
  }
  const allPass = results.length > 0 && results.every((r) => r.pass);
  console.log('══════════════════════════════════════════════════════════');
  console.log(allPass ? `${green}  ALL GATES PASS ✓${reset}\n` : `${red}  SOME GATES FAILED ✗${reset}\n`);
  process.exit(allPass ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
