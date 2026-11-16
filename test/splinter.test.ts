/**
 * Supabase splinter: the read-only guard, the SECURITY-only mapping to our own
 * wording, and that the query is always sent with read_only: true.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { resolve } from 'node:path';
import { assertReadOnlySql, splinterFindings, splinterNativeRuleId, mockSplinter, runSplinter, splinterRows, type SplinterLint } from '../shared/src/splinter.js';

const lint = (name: string, extra: Partial<SplinterLint> = {}): SplinterLint => ({ name, level: 'ERROR', categories: ['SECURITY'], metadata: { schema: 'public', name: 'notes' }, ...extra });

describe('read-only guard', () => {
  it('allows catalog SELECTs, a set_config do block, and write words inside strings or comments', () => {
    expect(() => assertReadOnlySql(`set local search_path = '';
      do $$ begin perform pg_catalog.set_config('splinter.x', '[]', true); end $$;
      -- drop table never runs, it is a comment
      (select 'rls_disabled' as name, 'Revoke SELECT -- from anon, then update' as description from pg_catalog.pg_class)
      union all (select "delete" from pg_catalog.pg_policy)`)).not.toThrow();
  });
  it('rejects writes, schema changes and grants, including inside a do block', () => {
    for (const sql of [
      'insert into public.notes values (1)',
      'select 1; update public.notes set x = 1',
      'create view v as select 1',
      'drop table public.notes',
      'grant select on public.notes to anon',
      "do $$ begin delete from public.notes; end $$",
      "select 'a''b'; truncate public.notes",
    ]) expect(() => assertReadOnlySql(sql), sql).toThrow(/not read-only/);
  });
});

describe('mapping', () => {
  it('keeps only SECURITY lints we have wording for, never INFO, one per object', () => {
    const out = splinterFindings([
      lint('rls_references_user_metadata'),
      lint('rls_references_user_metadata'),
      lint('unindexed_foreign_keys', { categories: ['PERFORMANCE'] }),
      lint('rls_enabled_no_policy', { level: 'INFO' }),
      lint('some_future_lint'),
    ]);
    expect(out.map((f) => f.ruleId)).toEqual(['SPLINTER_RLS_REFERENCES_USER_METADATA']);
    expect(out[0]).toMatchObject({ source: 'splinter', category: 'database', severity: 'high', location: { url: 'supabase:public.notes' } });
    expect(out[0]!.title).toBe('Rules on "notes" trust data users can edit themselves');
  });
  it('reads Postgres-style rows (categories as {A,B}, metadata as JSON text)', () => {
    const [f] = splinterFindings(splinterRows([{ name: 'rls_disabled_in_public', level: 'ERROR', categories: '{SECURITY}', metadata: '{"schema":"public","name":"profiles"}' }]));
    expect(f?.title).toBe('Row Level Security is off for "profiles"');
  });
  it('plain English: no dashes, never claims safe or secure', () => {
    const all = splinterFindings(Object.keys(wordingNames()).map((n) => lint(n)));
    expect(all.length).toBeGreaterThan(10);
    for (const f of all) {
      for (const t of [f.title, f.whyItMatters, f.fix, f.fixPrompt ?? '']) {
        expect(t).not.toMatch(/[—–]/);
        expect(t).not.toMatch(/\b(safe|secure)\b/i);
      }
    }
  });
  it('knows which of our own rules a lint duplicates', () => {
    const [f] = splinterFindings([lint('rls_disabled_in_public')]);
    expect(splinterNativeRuleId(f!)).toBe('DATABASE_RLS_DISABLED');
    expect(splinterNativeRuleId(splinterFindings([lint('auth_users_exposed')])[0]!)).toBeUndefined();
  });
  it('mock connections read splinter.json next to the fixture', () => {
    const ids = splinterFindings(mockSplinter(resolve(process.cwd(), 'test-fixtures/supabase-splinter'))).map((f) => f.ruleId);
    expect(ids.sort()).toEqual(['SPLINTER_RLS_DISABLED_IN_PUBLIC', 'SPLINTER_RLS_REFERENCES_USER_METADATA']);
  });
});

describe('runSplinter', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('sends the query with read_only: true and refuses SQL that writes', async () => {
    const calls: { url: string; body: any }[] = [];
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
      calls.push({ url, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify([{ name: 'auth_users_exposed', level: 'ERROR', categories: ['SECURITY'], metadata: { schema: 'public', name: 'members' } }]), { status: 200 });
    });
    const lints = await runSplinter('tok', 'abcdefghijklmnopqrst', 'select 1');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toContain('/v1/projects/abcdefghijklmnopqrst/database/query');
    expect(calls[0]!.body).toEqual({ query: 'select 1', read_only: true });
    expect(lints[0]?.name).toBe('auth_users_exposed');
    await expect(runSplinter('tok', 'abcdefghijklmnopqrst', 'delete from x')).rejects.toThrow(/not read-only/);
    expect(calls).toHaveLength(1);
  });
});

function wordingNames(): Record<string, true> {
  const names = ['rls_disabled_in_public', 'policy_exists_rls_disabled', 'auth_users_exposed', 'security_definer_view', 'rls_references_user_metadata', 'rls_policy_always_true', 'sensitive_columns_exposed', 'insecure_queue_exposed_in_api', 'anon_security_definer_function_executable', 'authenticated_security_definer_function_executable', 'materialized_view_in_api', 'foreign_table_in_api', 'public_bucket_allows_listing', 'pg_graphql_anon_table_exposed', 'function_search_path_mutable'];
  return Object.fromEntries(names.map((n) => [n, true]));
}
