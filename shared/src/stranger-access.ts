/**
 * Launch Check attack test 1: "a stranger reads your database".
 *
 * Two signals, combined, so an EMPTY table is never mistaken for a safe one:
 *   1. the access rules (Supabase RLS + grants, or Firestore security rules):
 *      would an anonymous visitor be allowed to read this table at all?
 *   2. a live count of what an anonymous visitor can actually read right now,
 *      using only the public key the app already ships to every browser.
 *
 * SAFETY (non-negotiable): read-only and minimal. Counts only, never row or
 * document contents: Supabase uses HEAD + `Prefer: count=…` (no body is sent
 * back), Firestore uses the built-in count() aggregation (no documents read).
 * At most one request per table, capped at `launchMaxTables`, short timeouts.
 * Nothing here is stored except table/collection names, counts and column NAMES
 * used to judge whether a table looks personal.
 */
import { config } from './config.js';

export type StrangerReason = 'rls_off' | 'open_policy' | 'open_rule' | 'live_read';

export interface StrangerTable {
  /** Table (Supabase) or collection (Firestore) name. */
  name: string;
  kind: 'table' | 'collection';
  /** The access rules let an anonymous visitor read it (true even when empty). */
  openByRule: boolean;
  reason: StrangerReason | null;
  /** Records a stranger could read right now; null when not measured. */
  count: number | null;
  countKind: 'exact' | 'estimated' | null;
  /** Looks like it holds personal data (drives the "public by choice" default). */
  personal: boolean;
  /** Column / field names that made it look personal (names only, no values). */
  personalHints: string[];
}

/** Reported to the customer: the rules leave it open, or strangers can read rows now. */
export const isStrangerReadable = (t: StrangerTable): boolean => t.openByRule || (t.count ?? 0) > 0;

const PERSONAL_COLUMN = /(e[-_]?mail|phone|mobile|address|street|postcode|postal|zip|city|card|payment|iban|stripe|token|password|passwd|secret|ssn|birth|dob|salary|first_?name|last_?name|full_?name)/i;
const PERSONAL_COLLECTION = /(user|profile|customer|order|payment|message|chat|account|subscription|invoice|booking|patient|contact)/i;

/* -------------------------------------------------------------------------- */
/* Supabase                                                                    */
/* -------------------------------------------------------------------------- */

export interface SupabaseSchema {
  tables: { name: string; columns: string[]; rls: boolean; anonCanSelect: boolean }[];
  policies: { table: string; cmd: string; roles: string[]; qual: string }[];
}

const ident = String.raw`(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?`;

/**
 * Parse schema SQL (repo migrations, or a fixture) into the same shape the live
 * Management API read produces. Tolerant by design: unknown statements are ignored.
 */
export function parseSupabaseSql(sql: string): SupabaseSchema {
  const tables = new Map<string, { name: string; columns: string[]; rls: boolean; anonCanSelect: boolean }>();
  const table = (name: string) => {
    const n = name.toLowerCase();
    if (!tables.has(n)) tables.set(n, { name: n, columns: [], rls: false, anonCanSelect: true });
    return tables.get(n)!;
  };
  for (const m of sql.matchAll(new RegExp(String.raw`create\s+table\s+(?:if\s+not\s+exists\s+)?${ident}\s*\(([\s\S]*?)\)\s*;`, 'gi'))) {
    const t = table(m[1]!);
    for (const line of m[2]!.split(/,(?![^(]*\))/)) {
      const col = line.trim().match(/^"?([a-z_][a-z0-9_]*)"?\s+[a-z]/i)?.[1];
      if (col && !/^(constraint|primary|foreign|unique|check)$/i.test(col)) t.columns.push(col.toLowerCase());
    }
  }
  for (const m of sql.matchAll(new RegExp(String.raw`alter\s+table\s+(?:only\s+)?${ident}\s+enable\s+row\s+level\s+security`, 'gi'))) table(m[1]!).rls = true;
  for (const m of sql.matchAll(new RegExp(String.raw`revoke\s+(?:select|all)(?:\s+privileges)?(?:\s*,\s*\w+)*\s+on\s+(?:table\s+)?${ident}\s+from\s+([^;]+);`, 'gi'))) {
    if (/\b(anon|public)\b/i.test(m[2]!)) table(m[1]!).anonCanSelect = false;
  }
  const policies: SupabaseSchema['policies'] = [];
  for (const m of sql.matchAll(new RegExp(String.raw`create\s+policy\s+(?:"[^"]*"|\S+)\s+on\s+${ident}([\s\S]*?);`, 'gi'))) {
    const rest = m[2]!;
    const cmd = (rest.match(/\bfor\s+(select|insert|update|delete|all)\b/i)?.[1] ?? 'all').toLowerCase();
    const roles = (rest.match(/\bto\s+([a-z_,\s]+?)(?=\s+(?:using|with)\b|$)/i)?.[1] ?? '')
      .split(',').map((r) => r.trim().toLowerCase()).filter(Boolean);
    const qual = rest.match(/\busing\s*\(([\s\S]*)\)\s*(?:with\s+check|$)/i)?.[1]?.trim() ?? '';
    policies.push({ table: m[1]!.toLowerCase(), cmd, roles, qual });
  }
  return { tables: [...tables.values()], policies };
}

/** A SELECT policy that lets the anonymous role through (no check on who is asking). */
function anonPolicyOpen(p: SupabaseSchema['policies'][number]): boolean {
  if (p.cmd !== 'select' && p.cmd !== 'all') return false;
  const forAnon = p.roles.length === 0 || p.roles.some((r) => r === 'anon' || r === 'public');
  if (!forAnon) return false;
  // Any reference to the caller's identity means strangers are filtered out.
  return !/auth\.|current_user|jwt|session_user|request\./i.test(p.qual);
}

/** Rule verdict per table: is an anonymous visitor allowed to read it? */
export function supabaseOpenByRule(schema: SupabaseSchema): Map<string, StrangerReason | null> {
  const out = new Map<string, StrangerReason | null>();
  for (const t of schema.tables) {
    if (!t.anonCanSelect) { out.set(t.name, null); continue; }
    if (!t.rls) { out.set(t.name, 'rls_off'); continue; }
    out.set(t.name, schema.policies.some((p) => p.table === t.name && anonPolicyOpen(p)) ? 'open_policy' : null);
  }
  return out;
}

/** Fixture-only deterministic counts: `-- veilguard-fixture rows: orders=1240, customers=0`. */
export function fixtureCounts(text: string): Map<string, number> {
  const out = new Map<string, number>();
  for (const m of text.matchAll(/veilguard-fixture rows:\s*([^\n]+)/gi)) {
    for (const pair of m[1]!.split(',')) {
      const [k, v] = pair.split('=').map((s) => s.trim());
      if (k && v && /^\d+$/.test(v)) out.set(k.toLowerCase(), Number(v));
    }
  }
  return out;
}

/** HEAD a PostgREST table as the anonymous role; the total comes back in Content-Range. No rows are transferred. */
export async function countAnonRows(restBase: string, anonKey: string, table: string, kind: 'exact' | 'estimated'): Promise<number | null> {
  try {
    const res = await fetch(`${restBase}/${encodeURIComponent(table)}?select=*`, {
      method: 'HEAD',
      headers: { apikey: anonKey, authorization: `Bearer ${anonKey}`, prefer: `count=${kind}`, 'range-unit': 'items', range: '0-0' },
      signal: AbortSignal.timeout(config.launchProbeTimeoutMs),
    });
    if (res.status !== 200 && res.status !== 206) return null; // 401/403/404: strangers can't read it
    const total = res.headers.get('content-range')?.split('/')[1];
    return total && /^\d+$/.test(total) ? Number(total) : null;
  } catch {
    return null; // timeout / network: unmeasured
  }
}

/**
 * Attack 1 on a Supabase project. `schema` comes from the read-only Management
 * API (or migrations / a fixture). In mock mode counts come from fixture comments
 * and only open-by-rule tables report rows (as RLS would filter the rest).
 */
export async function strangerAccessSupabase(args: {
  schema: SupabaseSchema;
  restBase?: string;
  anonKey?: string;
  mockCounts?: Map<string, number>;
}): Promise<StrangerTable[]> {
  const verdict = supabaseOpenByRule(args.schema);
  const tables = args.schema.tables.slice(0, config.launchMaxTables);
  return Promise.all(
    tables.map(async (t): Promise<StrangerTable> => {
      const reason = verdict.get(t.name) ?? null;
      let count: number | null = null;
      let countKind: StrangerTable['countKind'] = null;
      if (args.mockCounts) {
        count = reason ? (args.mockCounts.get(t.name) ?? 0) : 0;
        countKind = 'exact';
      } else if (args.restBase && args.anonKey) {
        count = await countAnonRows(args.restBase, args.anonKey, t.name, 'exact');
        countKind = count === null ? null : 'exact';
        if (count === null) {
          count = await countAnonRows(args.restBase, args.anonKey, t.name, 'estimated');
          countKind = count === null ? null : 'estimated';
        }
      }
      const hints = t.columns.filter((c) => PERSONAL_COLUMN.test(c));
      return {
        name: t.name,
        kind: 'table',
        openByRule: !!reason,
        reason: reason ?? ((count ?? 0) > 0 ? 'live_read' : null),
        count,
        countKind,
        personal: hints.length > 0 || PERSONAL_COLLECTION.test(t.name),
        personalHints: hints.slice(0, 6),
      };
    }),
  );
}

/* -------------------------------------------------------------------------- */
/* Firebase (Firestore)                                                        */
/* -------------------------------------------------------------------------- */

/**
 * Which collections do the Firestore security rules let an unauthenticated
 * visitor read? A read allowed with no condition, `if true`, or a condition that
 * never looks at `request.auth` (e.g. the "test mode" date rule) counts as open.
 * `*` marks a recursive wildcard (`/{document=**}`) that opens every collection.
 */
export function firestoreOpenCollections(rules: string): Set<string> {
  const open = new Set<string>();
  const stack: string[] = [];
  // Walk `match <path> {` / `}` / `allow …;` tokens, tracking the current path.
  const tokens = rules.replace(/\/\/[^\n]*/g, '').matchAll(/match\s+(\/\S+)\s+\{|(\})|allow\s+([^:;]+?)\s*(?::\s*if\s+([^;]+))?;/g);
  for (const t of tokens) {
    if (t[1]) { stack.push(t[1]); continue; }
    if (t[2]) { stack.pop(); continue; }
    const ops = t[3] ?? '';
    if (!/\b(read|get|list)\b/.test(ops)) continue;
    const cond = (t[4] ?? 'true').trim();
    const openCond = cond === 'true' || !/request\.auth/.test(cond);
    if (!openCond) continue;
    const path = stack.join('').replace(/^\/databases\/\{[^}]+\}\/documents/, '');
    if (/\{[^}]*=\*\*\}/.test(path.split('/')[1] ?? '')) { open.add('*'); continue; }
    const coll = path.split('/').filter(Boolean)[0];
    if (coll && !coll.startsWith('{')) open.add(coll);
  }
  return open;
}

/** Collection names the app's code reads or writes: `collection(db, 'x')`, `.collection('x')`. */
export function firestoreCollectionsInCode(texts: string[]): Set<string> {
  const out = new Set<string>();
  for (const s of texts) {
    for (const m of s.matchAll(/collection(?:Group)?\(\s*(?:[A-Za-z_$][\w$]*\s*,\s*)?["'`]([A-Za-z0-9_-]{1,60})["'`]/g)) out.add(m[1]!);
  }
  return out;
}

/** Count documents a stranger can read in one collection (count() aggregation; no documents are read). */
export async function firestoreAnonCount(projectId: string, apiKey: string, collection: string): Promise<number | null> {
  try {
    const res = await fetch(
      `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents:runAggregationQuery?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ structuredAggregationQuery: { structuredQuery: { from: [{ collectionId: collection }] }, aggregations: [{ alias: 'n', count: {} }] } }),
        signal: AbortSignal.timeout(config.launchProbeTimeoutMs),
      },
    );
    if (!res.ok) return null; // PERMISSION_DENIED: strangers can't read it
    const body = (await res.json()) as { result?: { aggregateFields?: { n?: { integerValue?: string } } } }[];
    const n = body[0]?.result?.aggregateFields?.n?.integerValue;
    return n !== undefined && /^\d+$/.test(n) ? Number(n) : null;
  } catch {
    return null;
  }
}

/** Attack 1 on a Firebase app (rules + code from the connected repo, live count with the public config). */
export async function strangerAccessFirebase(args: {
  rules: string;
  codeTexts: string[];
  projectId?: string;
  apiKey?: string;
  mockCounts?: Map<string, number>;
}): Promise<StrangerTable[]> {
  const open = firestoreOpenCollections(args.rules);
  const names = new Set<string>([...firestoreCollectionsInCode(args.codeTexts), ...[...open].filter((c) => c !== '*')]);
  const list = [...names].slice(0, config.launchMaxTables);
  return Promise.all(
    list.map(async (name): Promise<StrangerTable> => {
      const openByRule = open.has('*') || open.has(name);
      let count: number | null = null;
      if (args.mockCounts) count = openByRule ? (args.mockCounts.get(name.toLowerCase()) ?? 0) : 0;
      else if (args.projectId && args.apiKey) count = await firestoreAnonCount(args.projectId, args.apiKey, name);
      return {
        name,
        kind: 'collection',
        openByRule,
        reason: openByRule ? 'open_rule' : (count ?? 0) > 0 ? 'live_read' : null,
        count,
        countKind: count === null ? null : 'exact',
        personal: PERSONAL_COLLECTION.test(name),
        personalHints: [],
      };
    }),
  );
}
