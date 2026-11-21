/**
 * Launch Check — pure logic: attack 1 rule analysis (open+empty, open+rows,
 * locked), fixture counts, the live HEAD count, Firestore rules, proof wording,
 * the ONE prompt (tool, rules, no dashes, manual steps), follow-ups.
 */
import { describe, it, expect, afterAll, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import {
  parseSupabaseSql,
  supabaseOpenByRule,
  fixtureCounts,
  strangerAccessSupabase,
  strangerAccessFirebase,
  firestoreOpenCollections,
  firestoreCollectionsInCode,
  countAnonRows,
  isStrangerReadable,
} from '../shared/src/stranger-access.js';
import { proofSentence, draftLaunchPrompt, keepsTheRules, manualStepsFor, followUpPrompt, toolKey, toolName, type PromptItem } from '../shared/src/launch-prompt.js';
import { config } from '../shared/src/config.js';

const VULN = readFileSync('test-fixtures/launch-app/supabase-vulnerable/schema.sql', 'utf8');
const FIXED = readFileSync('test-fixtures/launch-app/supabase-fixed/schema.sql', 'utf8');
const FB_RULES = readFileSync('test-fixtures/launch-app/firebase-vulnerable/firestore.rules', 'utf8');
const FB_CODE = readFileSync('test-fixtures/launch-app/firebase-vulnerable/src/db.js', 'utf8');
const FB_FIXED = readFileSync('test-fixtures/launch-app/firebase-fixed/firestore.rules', 'utf8');

describe('Supabase rules analysis', () => {
  it('flags RLS off and open policies, leaves owner-only tables locked', () => {
    const v = supabaseOpenByRule(parseSupabaseSql(VULN));
    expect(v.get('orders')).toBe('rls_off');
    expect(v.get('customers')).toBe('open_policy');
    expect(v.get('posts')).toBe('open_policy');
    expect(v.get('invoices')).toBeNull();
    expect(v.get('profiles')).toBeNull();
  });
  it('a revoked anon grant or an authenticated-only policy is not open to strangers', () => {
    const sql = `create table public.notes (id int, body text);\nrevoke select on public.notes from anon;\ncreate table public.chats (id int);\nalter table public.chats enable row level security;\ncreate policy "x" on public.chats for select to authenticated using (true);`;
    const v = supabaseOpenByRule(parseSupabaseSql(sql));
    expect(v.get('notes')).toBeNull();
    expect(v.get('chats')).toBeNull();
  });
  it('reads column names (to judge "looks personal") but never values', () => {
    const t = parseSupabaseSql(VULN).tables.find((x) => x.name === 'customers')!;
    expect(t.columns).toEqual(['id', 'user_id', 'phone', 'address']);
  });
  it('fixture counts parse', () => {
    expect(fixtureCounts(VULN).get('orders')).toBe(1240);
    expect(fixtureCounts(VULN).get('customers')).toBe(0);
  });
});

describe('Attack 1 on Supabase (mock counts)', () => {
  it('open with rows, open and empty, and locked', async () => {
    const res = await strangerAccessSupabase({ schema: parseSupabaseSql(VULN), mockCounts: fixtureCounts(VULN) });
    const by = Object.fromEntries(res.map((t) => [t.name, t]));
    expect(by.orders).toMatchObject({ openByRule: true, count: 1240, personal: true });
    expect(by.customers).toMatchObject({ openByRule: true, count: 0, personal: true });
    expect(by.posts).toMatchObject({ openByRule: true, count: 30, personal: false });
    expect(by.invoices).toMatchObject({ openByRule: false, count: 0 });
    expect(res.filter(isStrangerReadable).map((t) => t.name).sort()).toEqual(['customers', 'orders', 'posts']);
  });
  it('after the fix only the table the owner keeps public stays open', async () => {
    const res = await strangerAccessSupabase({ schema: parseSupabaseSql(FIXED), mockCounts: fixtureCounts(FIXED) });
    expect(res.filter(isStrangerReadable).map((t) => t.name)).toEqual(['posts']);
  });
});

describe('Live count (HEAD, no rows)', () => {
  let server: Server;
  let base = '';
  const seen: { method?: string; prefer?: string; range?: string }[] = [];
  beforeAll(async () => {
    server = createServer((req, res) => {
      seen.push({ method: req.method, prefer: String(req.headers.prefer), range: String(req.headers.range) });
      if (req.url?.startsWith('/locked')) { res.writeHead(401); return void res.end(); }
      res.writeHead(206, { 'content-range': '0-0/1240' });
      res.end();
    });
    await new Promise<void>((d) => server.listen(0, '127.0.0.1', () => d()));
    const a = server.address();
    base = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`;
  });
  afterAll(() => new Promise<void>((d) => server.close(() => d())));
  it('reads the total from Content-Range using HEAD and count=exact', async () => {
    expect(await countAnonRows(base, 'sb_publishable_x', 'orders', 'exact')).toBe(1240);
    expect(seen.at(-1)).toMatchObject({ method: 'HEAD', prefer: 'count=exact', range: '0-0' });
  });
  it('a refused table is unmeasured (null), never an error', async () => {
    expect(await countAnonRows(base, 'k', 'locked', 'exact')).toBeNull();
  });
});

describe('Attack 1 on Firebase (rules + code, mock counts)', () => {
  it('test-mode date rule and `if true` are open; an auth check is locked', () => {
    expect([...firestoreOpenCollections(FB_RULES)].sort()).toEqual(['orders', 'posts']);
    expect([...firestoreOpenCollections(FB_FIXED)]).toEqual([]);
    expect([...firestoreOpenCollections('match /databases/{d}/documents {\n match /{document=**} {\n allow read: if true;\n }\n}')]).toEqual(['*']);
  });
  it('finds collection names in code', () => {
    expect([...firestoreCollectionsInCode([FB_CODE])].sort()).toEqual(['messages', 'orders', 'posts', 'users']);
  });
  it('reports open with rows and open and empty; locked stays quiet', async () => {
    const res = await strangerAccessFirebase({ rules: FB_RULES, codeTexts: [FB_CODE], mockCounts: fixtureCounts(FB_RULES) });
    const open = res.filter(isStrangerReadable);
    expect(open.map((t) => [t.name, t.count]).sort()).toEqual([['orders', 320], ['posts', 0]]);
    expect(res.find((t) => t.name === 'users')).toMatchObject({ openByRule: false, count: 0 });
  });
});

describe('Proof wording (counts only, plain, no dashes)', () => {
  const base = { kind: 'table' as const, openByRule: true, reason: 'rls_off' as const, personal: true, personalHints: [] };
  it('rows, empty, unmeasured and estimated', () => {
    expect(proofSentence({ ...base, name: 'orders', count: 1240, countKind: 'exact' })).toBe('A stranger could read 1,240 records from your orders table.');
    expect(proofSentence({ ...base, name: 'customers', count: 0, countKind: 'exact' })).toBe('Your customers table is open to strangers. It is empty now, but anything saved here will be readable.');
    expect(proofSentence({ ...base, name: 'x', count: null, countKind: null })).toMatch(/open to strangers/);
    expect(proofSentence({ ...base, name: 'logs', count: 50000, countKind: 'estimated' })).toBe('A stranger could read about 50,000 records from your logs table.');
    expect(proofSentence({ ...base, kind: 'collection', name: 'orders', count: 1, countKind: 'exact' })).toBe('A stranger could read 1 record from your orders collection.');
  });
});

describe('The ONE prompt', () => {
  const items: PromptItem[] = [
    { key: 'table:orders', kind: 'table', title: 'x', table: 'orders', backend: 'supabase', tableKind: 'table' },
    { key: 'code:1', kind: 'code', title: 'Your Stripe secret key is in your app code', ruleId: 'SECRETS_STRIPE_SECRET_KEY', where: 'src/pay.ts:3' },
  ];
  it('has the guard rails, names each table, and asks for no keys', () => {
    const p = draftLaunchPrompt(items, 'lovable');
    expect(p).toMatch(/Change nothing else/);
    expect(p).toMatch(/Keep every existing feature/);
    expect(p).toContain('"orders"');
    expect(p).toMatch(/do not create, invent or paste any keys/);
    expect(p).not.toMatch(/[—–]/);
    expect(keepsTheRules(p, items)).toBe(true);
  });
  it('editor tools get a migration file, hosted builders a migration applied to the project', () => {
    expect(draftLaunchPrompt(items, 'cursor')).toMatch(/new SQL migration file/);
    expect(draftLaunchPrompt(items, 'lovable')).toMatch(/applied to my Supabase project/);
  });
  it('a code issue uses its own fix when it has one, else a general ask', () => {
    const withFix = draftLaunchPrompt([{ key: 'code:n', kind: 'code', title: 'Your .npmrc file is public and holds an npm token', ruleId: 'NUCLEI_NPMRC_AUTHTOKEN', fix: 'Remove this file from the folder your site is served from — then revoke the npm token.' }], 'lovable');
    expect(withFix).toContain('Remove this file from the folder your site is served from, then revoke the npm token.');
    expect(withFix).not.toMatch(/smallest change possible/);
    expect(withFix).not.toMatch(/[—–]/);
    expect(draftLaunchPrompt([{ key: 'code:x', kind: 'code', title: 'Something odd', ruleId: 'X' }], 'lovable')).toMatch(/smallest change possible/);
  });
  it('rejects a rewrite that drops a rule or a table, or adds dashes', () => {
    expect(keepsTheRules('Fix orders.', items)).toBe(false);
    expect(keepsTheRules('Change nothing else. Keep every existing feature working. orders — done', items)).toBe(false);
  });
  it('manual steps for a leaked key; none for a table', () => {
    const steps = manualStepsFor(items);
    expect(steps).toHaveLength(1);
    expect(steps[0]!.title).toBe('Replace the leaked Stripe key');
    expect(steps[0]!.steps[0]).toMatch(/Stripe dashboard/);
    expect(steps.flatMap((s) => s.steps).join(' ')).not.toMatch(/[—–]/);
  });
  it('follow ups repeat the instruction and the rule', () => {
    expect(followUpPrompt(items[0]!, 'bolt')).toMatch(/^My last change did not fix this yet\..*"orders".*Change nothing else/s);
  });
  it('maps onboarding labels to tools', () => {
    expect(toolKey('Claude Code')).toBe('claude-code');
    expect(toolKey('Something else')).toBeNull();
    expect(toolName('lovable')).toBe('Lovable');
    expect(toolName(null)).toBe('your AI coding tool');
  });
  it('config defaults', () => {
    expect(config.launchRunsPerDay).toBe(5);
    expect(config.launchRecheckDays).toBe(30);
    expect(config.launchPriceUsd).toBe(39);
  });
});

describe('Lovable Cloud: refs and the public key from the repo', () => {
  const jwt = (claims: object) => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.c2lnbmF0dXJlLXRlc3Q`;
  const REF = 'abcdefghijklmnopqrst';
  it('finds every project ref the repo points at', async () => {
    const { supabaseRefsIn } = await import('../shared/src/repo-texts.js');
    expect([...supabaseRefsIn([{ text: `const a = "https://${REF}.supabase.co"; // https://zzzzzzzzzzzzzzzzzzzz.supabase.co` }])].sort()).toEqual([REF, 'zzzzzzzzzzzzzzzzzzzz']);
  });
  it('returns a publishable or anon key, never a service role key', async () => {
    const { supabaseAnonKeyIn } = await import('../shared/src/repo-texts.js');
    const url = `https://${REF}.supabase.co`;
    expect(supabaseAnonKeyIn([{ text: `${url} ${jwt({ role: 'service_role', ref: REF })}` }], REF)).toBeNull();
    const anon = jwt({ role: 'anon', ref: REF });
    expect(supabaseAnonKeyIn([{ text: `${url} ${jwt({ role: 'service_role', ref: REF })} ${anon}` }], REF)).toBe(anon);
    expect(supabaseAnonKeyIn([{ text: `${url} ${jwt({ role: 'anon', ref: 'zzzzzzzzzzzzzzzzzzzz' })}` }], REF)).toBeNull();
    expect(supabaseAnonKeyIn([{ text: `${url} sb_publishable_KeyForUnitTests0123456789` }], REF)).toBe('sb_publishable_KeyForUnitTests0123456789');
    expect(supabaseAnonKeyIn([{ text: `sb_publishable_KeyForUnitTests0123456789` }], REF)).toBeNull(); // not this project's file
  });
});
