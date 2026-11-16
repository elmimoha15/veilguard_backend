/**
 * Supabase splinter (PostgreSQL License, Copyright (c) 2024, Supabase): the same
 * database checks as Supabase's own Security Advisor.
 *
 * Read-only by construction:
 *  - the pinned `splinter.sql` is downloaded into the worker image at build time
 *    (never committed here) and checked by `assertReadOnlySql` before every run;
 *  - it runs through the Management API with `read_only: true`, so Postgres
 *    itself refuses any write;
 *  - it only reads the system catalog (tables, policies, grants, functions), never
 *    rows of the customer's data.
 *
 * Only lints in the SECURITY category are kept, each with our own plain-English
 * title and fix. Lints we have no wording for are dropped rather than shown raw.
 */
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Finding } from 'veilguard-scanner';
import { runReadOnlyQuery } from './supabase-api.js';

export interface SplinterLint {
  name: string;
  level: 'ERROR' | 'WARN' | 'INFO' | string;
  categories: string[];
  metadata?: { schema?: string; name?: string; type?: string; [k: string]: unknown } | null;
  cache_key?: string;
}

/** Words that change data, schema or access. None may appear outside strings and comments. */
const WRITE_WORDS = /\b(insert|update|delete|merge|upsert|create|drop|alter|grant|revoke|truncate|copy|vacuum|reindex|cluster|comment|lock|call|refresh|import|listen|notify|prepare|execute|security\s+definer|pg_terminate_backend|pg_cancel_backend|lo_import|lo_export|dblink|pg_read_file|pg_write_file)\b/i;

/**
 * Throw unless the SQL only reads. Comments, quoted strings and quoted names are
 * blanked first (so a word inside a message never counts); dollar-quoted bodies
 * (a `do $$ … $$` block) are checked too, not skipped.
 */
export function assertReadOnlySql(sql: string): void {
  const hit = WRITE_WORDS.exec(codeOnly(sql));
  if (hit) throw new Error(`splinter SQL is not read-only (found "${hit[1]}")`);
}

/** The SQL with comments, 'strings' and "names" blanked, in one pass (so `--` inside a string is not a comment). */
function codeOnly(sql: string): string {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const c = sql[i]!;
    const two = sql.slice(i, i + 2);
    if (two === '--') {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end;
    } else if (two === '/*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
    } else if (c === "'" || c === '"') {
      // A doubled quote inside is an escaped quote, not the end.
      let j = i + 1;
      while (j < sql.length && !(sql[j] === c && sql[j + 1] !== c)) j += sql[j] === c ? 2 : 1;
      i = j + 1;
      out += ' ';
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** The pinned splinter query, from the worker image. Null when it is not installed (local dev, tests). */
export function loadSplinterSql(path = process.env.SPLINTER_SQL_PATH): string | null {
  if (!path || !existsSync(path)) return null;
  const sql = readFileSync(path, 'utf8');
  assertReadOnlySql(sql);
  return sql;
}

/** Run splinter read-only against the connected project. */
export async function runSplinter(accessToken: string, projectRef: string, sql: string): Promise<SplinterLint[]> {
  assertReadOnlySql(sql);
  const rows = await runReadOnlyQuery(accessToken, projectRef, sql);
  return splinterRows(rows);
}

/** Mock connections: a `splinter.json` (lint rows) next to the fixture migrations. */
export function mockSplinter(dir: string): SplinterLint[] {
  const p = join(dir, 'splinter.json');
  if (!existsSync(p)) return [];
  return splinterRows(JSON.parse(readFileSync(p, 'utf8')) as unknown[]);
}

/** Lint rows as the query returns them (Postgres arrays and jsonb may arrive as text). */
export function splinterRows(rows: unknown[]): SplinterLint[] {
  return rows.map(toLint).filter((l): l is SplinterLint => l !== null);
}

function toLint(r: unknown): SplinterLint | null {
  const o = r as Record<string, unknown>;
  if (!o || typeof o.name !== 'string') return null;
  const cats = Array.isArray(o.categories) ? o.categories.map(String) : typeof o.categories === 'string' ? o.categories.replace(/[{}]/g, '').split(',') : [];
  const meta = typeof o.metadata === 'string' ? safeJson(o.metadata) : (o.metadata as SplinterLint['metadata']);
  return { name: o.name, level: String(o.level ?? ''), categories: cats, metadata: meta ?? null, cache_key: typeof o.cache_key === 'string' ? o.cache_key : undefined };
}

function safeJson(s: string): SplinterLint['metadata'] {
  try { return JSON.parse(s) as SplinterLint['metadata']; } catch { return null; }
}

type Sev = Finding['severity'];
interface Wording {
  severity: Sev;
  /** Our native rule that already reports this from the same schema (the splinter copy is then dropped). */
  nativeRuleId?: string;
  title: (obj: string) => string;
  why: string;
  fix: (obj: string) => string;
}

/** Our own wording for each splinter security lint we show. */
const WORDING: Record<string, Wording> = {
  rls_disabled_in_public: {
    severity: 'critical',
    nativeRuleId: 'DATABASE_RLS_DISABLED',
    title: (t) => `Row Level Security is off for "${t}"`,
    why: 'This table is reachable through your public API and has no Row Level Security, so anyone with your public key can read and change every row.',
    fix: (t) => `Turn on Row Level Security for "${t}" and add policies so people only reach their own rows.`,
  },
  policy_exists_rls_disabled: {
    severity: 'high',
    title: (t) => `"${t}" has rules, but they are switched off`,
    why: 'You wrote policies for this table, but Row Level Security is not turned on, so none of them apply and the table is open.',
    fix: (t) => `Turn on Row Level Security for "${t}" so the policies you wrote take effect.`,
  },
  auth_users_exposed: {
    severity: 'critical',
    title: (v) => `The view "${v}" shows your users' account data`,
    why: 'This view reads from your sign-in accounts table and is reachable through your public API, so emails and account details can leak to anyone.',
    fix: (v) => `Remove "${v}" from the public schema, or stop it reading auth.users. Give the anon and authenticated roles no access to it.`,
  },
  security_definer_view: {
    severity: 'high',
    nativeRuleId: 'DATABASE_SECURITY_DEFINER_VIEW',
    title: (v) => `The view "${v}" skips your database rules`,
    why: 'This view runs with its creator\'s rights, so Row Level Security on the tables behind it does not apply to whoever reads the view.',
    fix: (v) => `Recreate "${v}" with \`security_invoker = on\` so the reader's own rules apply.`,
  },
  rls_references_user_metadata: {
    severity: 'high',
    title: (t) => `Rules on "${t}" trust data users can edit themselves`,
    why: 'A policy here reads user_metadata from the sign-in token. Users can change their own user_metadata, so they can give themselves access the rule meant to block.',
    fix: (t) => `In the policies on "${t}", use app_metadata (only your server can set it) or a table you control, never user_metadata.`,
  },
  rls_policy_always_true: {
    severity: 'high',
    nativeRuleId: 'DATABASE_RLS_PERMISSIVE_POLICY',
    title: (t) => `A rule on "${t}" lets everyone through`,
    why: 'One of the policies on this table is always true for writes, so it does not limit who can add, change or delete rows.',
    fix: (t) => `Replace the always-true policy on "${t}" with an owner check, for example \`auth.uid() = user_id\`.`,
  },
  sensitive_columns_exposed: {
    severity: 'critical',
    title: (t) => `"${t}" has sensitive columns and no Row Level Security`,
    why: 'This table has columns that look sensitive (like passwords, tokens or personal details), is reachable through your public API, and has no Row Level Security.',
    fix: (t) => `Turn on Row Level Security for "${t}" with owner-only policies, and move secrets out of tables the API can reach.`,
  },
  insecure_queue_exposed_in_api: {
    severity: 'high',
    title: (q) => `The queue "${q}" is open through your public API`,
    why: 'This message queue is reachable through your public API without Row Level Security, so anyone could read or add jobs.',
    fix: (q) => `Turn on Row Level Security for "${q}", or move it out of the schemas your API exposes.`,
  },
  anon_security_definer_function_executable: {
    severity: 'high',
    title: (f) => `Anyone can run the function "${f}" with full rights`,
    why: 'This function runs with its creator\'s rights, skipping Row Level Security, and visitors who are not signed in may call it through your public API.',
    fix: (f) => `Revoke execute on "${f}" from anon, or make it run with the caller's rights (security invoker) if it does not need more.`,
  },
  authenticated_security_definer_function_executable: {
    severity: 'medium',
    title: (f) => `Any signed-in user can run the function "${f}" with full rights`,
    why: 'This function runs with its creator\'s rights, skipping Row Level Security, and every signed-in user may call it through your public API.',
    fix: (f) => `Check that "${f}" only acts on the caller's own data, or revoke execute from authenticated.`,
  },
  materialized_view_in_api: {
    severity: 'medium',
    title: (v) => `The saved view "${v}" is readable through your public API`,
    why: 'Materialized views do not support Row Level Security, so everything in this one can be read by anyone who can reach your API.',
    fix: (v) => `Move "${v}" out of the public schema, or revoke select on it from anon and authenticated.`,
  },
  foreign_table_in_api: {
    severity: 'medium',
    title: (t) => `The linked table "${t}" is readable through your public API`,
    why: 'Foreign tables do not support Row Level Security, so data behind this one can be read by anyone who can reach your API.',
    fix: (t) => `Move "${t}" out of the public schema, or revoke access to it from anon and authenticated.`,
  },
  public_bucket_allows_listing: {
    severity: 'medium',
    title: (b) => `Anyone can list every file in the "${b}" bucket`,
    why: 'This storage bucket is public and a policy also lets people list its contents, so anyone can see and download every file name in it, not just links you share.',
    fix: (b) => `Remove the broad select policy on storage.objects for "${b}". Public buckets serve files by link without it.`,
  },
  pg_graphql_anon_table_exposed: {
    severity: 'medium',
    title: (t) => `"${t}" is visible to visitors through GraphQL`,
    why: 'Visitors who are not signed in can see this table in your GraphQL schema. If its rules are loose, they can read it there too.',
    fix: (t) => `Revoke select on "${t}" from anon if visitors do not need it, and check its Row Level Security policies.`,
  },
  function_search_path_mutable: {
    severity: 'low',
    title: (f) => `The function "${f}" has no fixed search path`,
    why: 'Without a fixed search path, someone who can create objects in your database could make this function run their code instead of yours.',
    fix: (f) => `Add \`set search_path = ''\` to "${f}" and use fully qualified names inside it.`,
  },
};

/** Which native rule a splinter lint duplicates (if any). */
export function splinterNativeRuleId(f: Finding): string | undefined {
  return WORDING[f.ruleId.replace(/^SPLINTER_/, '').toLowerCase()]?.nativeRuleId;
}

/** SECURITY lints we have wording for, as findings. One per lint and object. */
export function splinterFindings(lints: SplinterLint[]): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const l of lints) {
    const w = WORDING[l.name];
    if (!w || !l.categories.includes('SECURITY') || l.level === 'INFO') continue;
    const schema = l.metadata?.schema ?? 'public';
    const obj = l.metadata?.name ?? '';
    const key = `${l.name}:${schema}.${obj}`;
    if (!obj || seen.has(key)) continue;
    seen.add(key);
    const fix = w.fix(obj);
    out.push({
      ruleId: `SPLINTER_${l.name.toUpperCase()}`,
      category: 'database',
      severity: w.severity,
      cwe: 'CWE-284',
      owasp: 'A01:2021',
      title: w.title(obj),
      whyItMatters: w.why,
      evidence: `Supabase database check ${l.name} on ${schema}.${obj}`,
      location: { url: `supabase:${schema}.${obj}` },
      fix,
      fixPrompt: `In Supabase: ${fix} Change nothing else.`,
      confidence: 'high',
      mode: 'whitebox',
      source: 'splinter',
    } as Finding);
  }
  return out;
}
