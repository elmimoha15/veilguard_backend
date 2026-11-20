import { mkdirSync, cpSync, rmSync, existsSync, readdirSync, statSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execa } from 'execa';
import { buildContext, runScan as runEngine, grade, findingId, SECURITY_HEADERS_RULE_ID } from 'veilguard-scanner';
import type { Finding, Counts, Grade, PassedCheck } from 'veilguard-scanner';
import { config } from '../../shared/src/config.js';
import { decryptJson, encryptJson } from '../../shared/src/crypto.js';
import { installationToken } from '../../shared/src/github-app.js';
import { refreshAccessToken, fetchSchemaSql, fetchStrangerSchema, fetchAnonKey } from '../../shared/src/supabase-api.js';
import { launchNucleiFindings } from '../../shared/src/nuclei.js';
import { guardPublicTarget } from '../../functions/src/target-guard.js';
import { loadSplinterSql, runSplinter, mockSplinter, splinterFindings, splinterNativeRuleId } from '../../shared/src/splinter.js';
import { parseSupabaseSql, fixtureCounts, strangerAccessSupabase, strangerAccessFirebase, isStrangerReadable, type StrangerTable } from '../../shared/src/stranger-access.js';
import { proofSentence } from '../../shared/src/launch-prompt.js';
import { ATTACK_RULE_ID } from '../../shared/src/launch.js';
import { readTexts, firebaseConfigIn, supabaseAnonKeyIn } from '../../shared/src/repo-texts.js';
import {
  getEncryptedSecret,
  writeFinding,
  writeAiFix,
  updateProgress,
  updateEncryptedSecret,
  patchConnectionMeta,
} from '../../shared/src/firestore.js';
import { generateFix, fixCacheKey, readFixCache, writeFixCache, AiFixUnavailableError, resetAiUsage, getAiUsage } from '../../shared/src/claude-fix.js';
import { underAiFixCap, bumpClaudeCall, bumpClaudeTokens } from '../../shared/src/usage.js';
import type { ScanDoc, GitHubSecret, SupabaseSecret } from '../../shared/src/types.js';
import { loadDismissedKeys, fpKey } from '../../shared/src/dismissals.js';

/** Thrown when a Supabase token can't be refreshed — the user must reconnect. */
export class NeedsReconnectError extends Error {}

/** What buildDeepWorkspace surfaces beyond the workspace path (ephemeral). */
export interface DeepWorkspace {
  ws: string;
  /** True when the full-history clone timed out and we fell back to a shallow
   *  (current-files-only) clone — surfaced to the user as a note. */
  historyTruncated: boolean;
  /** Launch Check runs only: attack 1 results (names + counts, never contents). */
  stranger?: StrangerTable[];
  launchMeta?: { backend: 'supabase' | 'firebase'; tablesChecked: number };
  /** Supabase splinter (read-only catalog checks): findings, or 'failed' when it could not run. */
  splinter?: Finding[] | 'failed';
  /** Coverage notes for the user (what could not be checked). */
  notes?: string[];
}

/** Deterministic ephemeral workspace path for a scan (so cleanup is verifiable). */
export function workspacePath(scanId: string): string {
  return join(tmpdir(), 'veilguard-ws', scanId);
}

/** Guaranteed cleanup — safe to call multiple times. */
export function removeWorkspace(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    /* best-effort; force:true already ignores missing */
  }
}

// Directories the scanner NEVER reads (mirrors the engine's IGNORE list). The
// size cap exists to protect the SCAN, so it must measure only what gets scanned
// — counting .git history or committed node_modules/build output would reject
// repos whose actual source is small.
const SIZE_IGNORE_DIRS = new Set([
  '.git', 'node_modules', '.next', 'dist', 'build', 'coverage',
  'venv', '.venv', '__pycache__', 'vendor', '.tox', '.mypy_cache', '.pytest_cache', '.gradle',
]);
// The engine only ever READS files under this size (see recon.ts readFile), so
// bigger files (videos, images, datasets, binaries) never affect the scan's
// memory — counting them toward the cap would reject repos with heavy assets but
// small source. Measure only what actually gets scanned.
const MAX_SCANNED_FILE_BYTES = 2_000_000;

function dirSize(dir: string): number {
  let total = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory() && SIZE_IGNORE_DIRS.has(entry.name)) continue; // never scanned → don't count
    const p = join(dir, entry.name);
    if (entry.isDirectory()) total += dirSize(p);
    else if (entry.isFile()) {
      const sz = statSync(p).size;
      if (sz < MAX_SCANNED_FILE_BYTES) total += sz; // only count files the engine will actually read
    }
    if (total > config.deepScanMaxBytes) return total; // early-out
  }
  return total;
}

/**
 * Fetch the user's connected source(s) into a fresh ephemeral workspace. Source
 * is NEVER persisted anywhere — it lives only under this tmp dir, which the
 * caller deletes in a finally block. Throws (→ scan marked 'error') on bad
 * credential, missing repo, or size-cap breach.
 */
export async function buildDeepWorkspace(scanId: string, uid: string, doc: ScanDoc): Promise<DeepWorkspace> {
  const ws = workspacePath(scanId);
  removeWorkspace(ws); // in case of a retry
  mkdirSync(ws, { recursive: true });
  let historyTruncated = false;
  const launch = doc.origin === 'launch';
  let stranger: StrangerTable[] | undefined;
  let launchMeta: DeepWorkspace['launchMeta'];
  let splinter: DeepWorkspace['splinter'];
  const notes: string[] = [];

  if (doc.sources?.github) {
    const blob = await getEncryptedSecret(uid, 'github');
    if (!blob) throw new Error('github not connected');
    const secret = decryptJson<GitHubSecret>(blob);
    if (secret.mock) {
      if (!existsSync(secret.repoPath)) throw new Error('connected repo path no longer exists');
      // Simulate a shallow clone: copy the repo into the ephemeral workspace.
      cpSync(secret.repoPath, ws, { recursive: true });
    } else {
      // Real: mint a fresh, short-lived, repo-scoped installation token and do a
      // read-only shallow clone. The token is never stored. Clone the repo the
      // user chose for THIS scan (validated at create time); fall back to the
      // connection's default repo for older scans without an explicit choice.
      const repo = doc.sources.githubRepo ?? secret.repo;
      const token = await installationToken(secret.installationId);
      const url = `https://x-access-token:${token}@github.com/${repo}.git`;
      // FULL clone (not --depth 1): gitleaks scans commit history, so a secret
      // that was committed then removed is still caught. `.git` is kept for the
      // scan and wiped with the whole workspace in the caller's finally
      // (removeWorkspace) — repo contents are never persisted. The size cap
      // ignores .git (see dirSize), so history size never trips it.
      //
      // The clone gets its OWN bounded budget (cloneTimeoutMs). If a huge history
      // blows it, fall back to a shallow clone so the scan still runs on current
      // files — gitleaks then uses working-tree (`dir`) mode — and flag it so the
      // user knows history wasn't scanned. Non-timeout failures (auth, missing
      // repo) are NOT swallowed: they rethrow and surface as a clear scan error.
      try {
        await execa('git', ['clone', url, ws], { timeout: config.cloneTimeoutMs });
      } catch (err) {
        if (!(err as { timedOut?: boolean }).timedOut) throw err;
        console.warn(`[deepScan] full clone timed out for ${repo}; falling back to shallow (current files only)`);
        removeWorkspace(ws); // clear the partial clone — `git clone` needs an empty target
        mkdirSync(ws, { recursive: true });
        await execa('git', ['clone', '--depth', '1', url, ws], { timeout: 120_000 });
        // A depth-1 clone has no usable history; drop .git so gitleaks picks `dir` mode.
        rmSync(join(ws, '.git'), { recursive: true, force: true });
        historyTruncated = true;
      }
    }
  }

  if (doc.sources?.supabase) {
   try {
    const blob = await getEncryptedSecret(uid, 'supabase');
    if (!blob) throw new Error('supabase not connected');
    const secret = decryptJson<SupabaseSecret>(blob);
    const dest = join(ws, 'supabase', 'migrations');
    mkdirSync(dest, { recursive: true });

    if (secret.mode === 'mock-path') {
      // Legacy direct-mock: copy the fixture's .sql into the workspace.
      if (!existsSync(secret.policiesPath)) throw new Error('connected policies path no longer exists');
      for (const f of readdirSync(secret.policiesPath)) {
        if (f.endsWith('.sql')) cpSync(join(secret.policiesPath, f), join(dest, f));
      }
      splinter = splinterFindings(mockSplinter(secret.policiesPath));
      // Database probing only happens in a Launch Check (paid, connected, consented).
      if (launch) {
        const sql = concatSql(dest);
        stranger = await strangerAccessSupabase({ schema: parseSupabaseSql(sql), mockCounts: fixtureCounts(sql) });
      }
    } else {
      // OAuth: ensure a live access token (refresh if expired), then pull the
      // read-only schema + policies. On refresh failure, flag "needs reconnect"
      // and abort THIS scan cleanly (never crash the worker).
      const token = await ensureFreshSupabaseToken(uid, secret);

      if (secret.mock) {
        // Mock OAuth: the connection points at the local fixture.
        const src = secret.policiesPath;
        if (!src || !existsSync(src)) throw new Error('connected policies path no longer exists');
        for (const f of readdirSync(src)) {
          if (f.endsWith('.sql')) cpSync(join(src, f), join(dest, f));
        }
        splinter = splinterFindings(mockSplinter(src));
      } else {
        const sql = await fetchSchemaSql(token, secret.projectRef);
        writeFileSync(join(dest, 'schema.sql'), sql);
        // Supabase's own database checks. SELECTs on the system catalog only, run
        // with read_only: true. A failure never fails the scan; it adds a note.
        const splinterSql = loadSplinterSql();
        if (splinterSql) {
          splinter = await runSplinter(token, secret.projectRef, splinterSql).then(splinterFindings, (e: unknown) => {
            console.error(`[deepScan] splinter skipped for ${uid}: ${e instanceof Error ? e.message : String(e)}`);
            return 'failed' as const;
          });
        }
      }
      if (launch) {
        // Launch Check attack 1: rules + live counts (HEAD, no rows) for every table.
        if (secret.mock) {
          const sql = concatSql(dest);
          stranger = await strangerAccessSupabase({ schema: parseSupabaseSql(sql), mockCounts: fixtureCounts(sql) });
        } else {
          const [schema, anonKey] = await Promise.all([fetchStrangerSchema(token, secret.projectRef), fetchAnonKey(token, secret.projectRef)]);
          stranger = await strangerAccessSupabase({ schema, restBase: `https://${secret.projectRef}.supabase.co/rest/v1`, anonKey: anonKey ?? undefined });
        }
      }
      // Other deep scans only READ the schema and policies; database probing
      // happens only in a Launch Check (paid, connected, consented).
      // A successful fetch means the connection is healthy again.
      await patchConnectionMeta(uid, 'supabase', { needsReconnect: false });
    }
    if (launch && stranger) launchMeta = { backend: 'supabase', tablesChecked: stranger.length };
   } catch (e) {
    // A Supabase connection problem (403 / expired / revoked / missing secret) must
    // NEVER fail the code scan. Skip the live DB enrichment — the repo's own .sql
    // migrations are still analyzed — and flag the connection so the UI prompts a
    // reconnect. The whole code scan then completes normally.
    console.error(`[deepScan] supabase enrichment skipped for ${uid}: ${e instanceof Error ? e.message : String(e)}`);
    await patchConnectionMeta(uid, 'supabase', { needsReconnect: true }).catch(() => {});
    // A Launch Check must never look "clean" because the attack could not run.
    if (launch) throw new NeedsReconnectError('supabase connection needed for the Launch Check');
   }
  }

  // Launch Check on Supabase with no Supabase account to connect (Lovable Cloud):
  // tables + rules come from the repo's migrations, the key is the PUBLIC one the
  // repo ships, and the live count is the same HEAD request (no rows).
  if (launch && doc.sources?.supabaseRepoRef && !doc.sources.supabase) {
    const ref = doc.sources.supabaseRepoRef;
    const sql = concatSql(join(ws, 'supabase', 'migrations'));
    if (!sql.trim()) {
      stranger = [];
      notes.push('We found no database migrations in your repo, so we could not list your tables to test. Connect Supabase, or add your migrations to the repo, and run the check again.');
    } else {
      const schema = parseSupabaseSql(sql);
      const anonKey = supabaseAnonKeyIn(readTexts(ws), ref);
      stranger = config.mockConnections
        ? await strangerAccessSupabase({ schema, mockCounts: fixtureCounts(sql) })
        : await strangerAccessSupabase({ schema, restBase: `https://${ref}.supabase.co/rest/v1`, anonKey: anonKey ?? undefined });
      if (!anonKey && !config.mockConnections) notes.push('We could not find your public Supabase key in the repo, so we checked your rules but could not count rows.');
    }
    launchMeta = { backend: 'supabase', tablesChecked: stranger.length };
  }

  // Launch Check on Firebase: Firestore rules + collection names come from the
  // connected repo; the live count uses the app's PUBLIC web config. No documents read.
  if (launch && doc.sources?.firebase) {
    const texts = readTexts(ws);
    const rules = texts.filter((t) => t.path.endsWith('firestore.rules')).map((t) => t.text).join('\n');
    const code = texts.filter((t) => /\.(js|jsx|ts|tsx|mjs|vue|svelte)$/i.test(t.path)).map((t) => t.text);
    const fb = firebaseConfigIn(texts);
    stranger = await strangerAccessFirebase({
      rules,
      codeTexts: code,
      ...(config.mockConnections ? { mockCounts: fixtureCounts(texts.map((t) => t.text).join('\n')) } : { projectId: fb.projectId, apiKey: fb.apiKey }),
    });
    launchMeta = { backend: 'firebase', tablesChecked: stranger.length };
  }

  // Final safety cap so a pathologically huge repo can't OOM the worker. Set high
  // (deepScanMaxWorkspaceBytes, 2GB) so ordinary big repos are ALLOWED — the UI
  // warns the user up-front that a large repo takes a while — and only a truly
  // enormous clone fails here with a clear error.
  if (dirSize(ws) > config.deepScanMaxWorkspaceBytes) {
    throw new Error(`workspace exceeds size cap (${config.deepScanMaxWorkspaceBytes} bytes)`);
  }
  return { ws, historyTruncated, stranger, launchMeta, splinter, notes };
}

/** Concatenate the .sql files just written to `dir` (for the anon-read probe). */
function concatSql(dir: string): string {
  if (!existsSync(dir)) return '';
  return readdirSync(dir)
    .filter((f) => f.endsWith('.sql'))
    .map((f) => readFileSync(join(dir, f), 'utf8'))
    .join('\n');
}

/**
 * Return a non-expired Supabase access token, refreshing server-side if needed.
 * Persists a refreshed token back to secrets/{uid}. If refresh fails, marks the
 * connection needsReconnect and throws NeedsReconnectError so the scan ends in a
 * clean 'error' state (the worker's catch handles it) — never an uncaught crash.
 */
async function ensureFreshSupabaseToken(
  uid: string,
  secret: Extract<SupabaseSecret, { mode: 'oauth' }>,
): Promise<string> {
  const expired = typeof secret.expiresAt === 'number' && Date.now() >= secret.expiresAt - 60_000;
  if (!expired) return secret.accessToken;
  if (!secret.refreshToken) {
    await patchConnectionMeta(uid, 'supabase', { needsReconnect: true });
    throw new NeedsReconnectError('Supabase access token expired and no refresh token — reconnect Supabase');
  }
  try {
    const next = await refreshAccessToken(secret.refreshToken);
    const updated: SupabaseSecret = { ...secret, accessToken: next.accessToken, refreshToken: next.refreshToken ?? secret.refreshToken, expiresAt: next.expiresAt };
    await updateEncryptedSecret(uid, 'supabase', encryptJson(updated));
    return next.accessToken;
  } catch {
    await patchConnectionMeta(uid, 'supabase', { needsReconnect: true });
    throw new NeedsReconnectError('Supabase token refresh failed — reconnect Supabase');
  }
}

/**
 * Run the engine's white-box rules over the workspace, plus the black-box rules
 * over an optional URL, streaming findings to Firestore and returning a unified
 * grade over the deduped union.
 */
/** Detected tech stack of a scanned repo — drives the "connect Supabase" / Firebase hints. */
export interface DetectedStack {
  supabase?: boolean;
  firebase?: boolean;
  firebaseRulesInRepo?: boolean;
}

/** Infer the stack from the cloned repo's deps + files (no engine change, no content-wide scan). */
function detectStack(repo: { files: string[]; packageManifest: { allDeps?: Record<string, string> } | null } | undefined): DetectedStack {
  if (!repo) return {};
  const deps = repo.packageManifest?.allDeps ?? {};
  const files = repo.files;
  const hasDep = (names: string[]) => names.some((n) => n in deps);

  const supabase =
    hasDep(['@supabase/supabase-js', 'supabase', '@supabase/ssr', '@supabase/auth-helpers-nextjs']) ||
    files.some((f) => /(^|\/)supabase\//i.test(f) || /supabase\/config\.toml$/i.test(f));
  const firebase =
    hasDep(['firebase', 'firebase-admin', '@angular/fire']) ||
    files.some((f) => /(^|\/)firebase\.json$/i.test(f) || /(^|\/)\.firebaserc$/i.test(f));
  const firebaseRulesInRepo = files.some((f) => /\.rules$/i.test(f));

  const stack: DetectedStack = {};
  if (supabase) stack.supabase = true;
  if (firebase) { stack.firebase = true; stack.firebaseRulesInRepo = firebaseRulesInRepo; }
  return stack;
}

export interface AiUsageSummary { model: string; calls: number; inputTokens: number; outputTokens: number; estCostUsd: number }

export async function runDeepEngine(
  scanId: string,
  workspace: string,
  doc: ScanDoc,
  stranger: StrangerTable[] = [],
  splinter: DeepWorkspace['splinter'] = [],
): Promise<{ grade: Grade; score: number; counts: Counts; passed: PassedCheck[]; stack: DetectedStack; aiUsage?: AiUsageSummary; notes: string[] }> {
  const all: Finding[] = [];
  const passes: PassedCheck[] = [];
  // Findings the owner marked "not an issue" for this app: stored flagged, never graded.
  const dismissed = await loadDismissedKeys(doc.ownerUid, doc);
  // Security headers are ONE "Good to have" finding per app. With a live URL
  // too, the live response is the truth (it's what browsers get, wherever the
  // headers are set), so the repo-side one is held back and only kept if the
  // URL couldn't be checked.
  let heldRepoHeaders: Finding | null = null;
  const onFinding = (f: Finding) => {
    if (doc.sources?.url && f.ruleId === SECURITY_HEADERS_RULE_ID && f.mode === 'whitebox') {
      heldRepoHeaders = f;
      return;
    }
    all.push(f);
    return writeFinding(scanId, f, dismissed);
  };
  const writeNow = (f: Finding) => {
    all.push(f);
    return writeFinding(scanId, f, dismissed);
  };
  const onProgress = (p: { done: number; total: number; phase: string }) => updateProgress(scanId, p);

  // White-box over the connected source. External engines (gitleaks + osv-scanner)
  // run here — repo/upload scans only — bounded per-tool so one huge repo can't
  // hang the worker; a tool that fails/times out is dropped and the scan still
  // completes with native + the other engine's results.
  const repoCtx = await buildContext({ type: 'repo', value: workspace });
  const stack = detectStack(repoCtx.repo);
  const repoReport = await runEngine(repoCtx, {
    skipEngines: !config.enginesEnabled,
    engineTimeoutMs: config.engineTimeoutMs,
    onFinding,
    onProgress,
  });
  passes.push(...repoReport.passed);
  // Coverage notes from the engine (e.g. "couldn't check your dependencies").
  const notes = repoReport.notes ?? [];

  // Supabase splinter: skip a check our own rules already reported from the same schema.
  if (splinter === 'failed') {
    notes.push("We couldn't run Supabase's own database checks this time. Your rules and code were still checked.");
  } else {
    const nativeIds = new Set(all.map((f) => f.ruleId));
    for (const f of splinter) {
      const dup = splinterNativeRuleId(f);
      if (!dup || !nativeIds.has(dup)) await onFinding(f);
    }
  }

  // Launch Check attack 1: one finding per table a stranger can read (or that
  // the rules leave open, even when empty). Counts and names only.
  for (const t of stranger.filter(isStrangerReadable)) {
    await onFinding(attackFinding(t));
  }

  // Optional black-box over a provided URL — one unified grade over the app.
  if (doc.sources?.url) {
    const urlCtx = await buildContext({ type: 'url', value: doc.sources.url });
    passes.push(...(await runEngine(urlCtx, { skipEngines: true, onFinding, onProgress })).passed);
    if (heldRepoHeaders && !urlCtx.http?.reachable) await writeNow(heldRepoHeaders);
  }

  // Launch Check only (paid, connected, consented): Nuclei's hand-picked GET
  // checks for files and dev tools that should never be public. Never the free scan.
  if (doc.origin === 'launch' && doc.sources?.url && guardPublicTarget({ type: 'url', value: doc.sources.url }, config.allowPrivateTargets).ok) {
    const live = await launchNucleiFindings(doc.sources.url);
    if (live === 'failed') notes.push("We couldn't finish the extra checks on your live site this time. Everything else was checked.");
    else for (const f of live) await onFinding(f);
  }

  // Dedupe by stable finding id (a finding could surface from >1 source).
  const seen = new Set<string>();
  const uniq = all.filter((f) => {
    const k = findingId(f);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  // Slice 8: replace the canned fix with a Claude-tailored one for the top
  // findings, while the source workspace is still on disk. Best-effort — never
  // fails the scan. Deep scans are Guard-only, so this is inherently paid-only.
  const active = uniq.filter((f) => !dismissed.has(fpKey(f)));
  // Launch Check runs don't need per-finding tailored fixes (the customer gets ONE
  // prompt for everything), so they skip this Claude pass to keep the cost low.
  const usage = doc.origin === 'launch' ? undefined : await enhanceWithAiFixes(scanId, workspace, active, doc.ownerUid ?? undefined);

  let aiUsage: AiUsageSummary | undefined;
  if (usage && usage.calls > 0) {
    const estCostUsd = +(
      (usage.inputTokens / 1_000_000) * config.aiPriceInPerMTok +
      (usage.outputTokens / 1_000_000) * config.aiPriceOutPerMTok
    ).toFixed(6);
    aiUsage = { model: config.aiFixModel, calls: usage.calls, inputTokens: usage.inputTokens, outputTokens: usage.outputTokens, estCostUsd };
    if (doc.ownerUid) await bumpClaudeTokens(doc.ownerUid, usage.inputTokens, usage.outputTokens, estCostUsd).catch(() => {});
    console.log(`[claude-fix] scan ${scanId} AI usage: ${usage.calls} calls, ${usage.inputTokens}+${usage.outputTokens} tok, ~$${estCostUsd} (${config.aiFixModel})`);
  }

  // Dedupe passes by id across the code + URL sub-scans; set counts.passed so the
  // tile/count matches the list. Passes never affect grade/score.
  const passSeen = new Set<string>();
  const passed = passes.filter((p) => (passSeen.has(p.id) ? false : (passSeen.add(p.id), true)));
  const graded = grade(active);
  graded.counts.passed = passed.length;
  return { ...graded, passed, stack, aiUsage, notes };
}

const AI_SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** file:line (or url) label for a finding, for the fix prompt context. */
function findingWhere(f: Finding): string | undefined {
  const loc = f.location;
  if (!loc) return undefined;
  if (loc.file) return loc.line ? `${loc.file}:${loc.line}` : loc.file;
  return loc.url;
}

/**
 * Read a small code window around a finding's location from the LIVE workspace.
 * Returns null when there's no file location (URL/DB findings) or the file is
 * gone. Path-traversal guarded — never reads outside the workspace.
 */
function extractSnippet(ws: string, loc: Finding['location']): string | null {
  if (!loc?.file) return null;
  const root = resolve(ws);
  const abs = resolve(ws, loc.file);
  if (abs !== root && !abs.startsWith(root + '/')) return null; // outside workspace → refuse
  if (!existsSync(abs) || !statSync(abs).isFile()) return null;
  let content: string;
  try {
    content = readFileSync(abs, 'utf8');
  } catch {
    return null;
  }
  const lines = content.split('\n');
  if (loc.line && loc.line >= 1) {
    const start = Math.max(0, loc.line - 5);
    return lines.slice(start, Math.min(lines.length, loc.line + 4)).join('\n');
  }
  return lines.slice(0, 40).join('\n');
}

/**
 * For the top-N (by severity) deep findings that have a code location + a canned
 * fix, generate a Claude-tailored fix and overwrite private/fix. Cached by
 * hash(ruleId+snippet) so identical/unchanged code reuses one result (no call).
 * Honors the per-scan cap (top-N) and the per-user monthly Claude cap.
 */
async function enhanceWithAiFixes(scanId: string, ws: string, findings: Finding[], uid: string | undefined): Promise<{ inputTokens: number; outputTokens: number; calls: number } | undefined> {
  if (!config.aiFixEnabled || !uid) return undefined;
  resetAiUsage(); // start counting this scan's Claude tokens
  const candidates = findings
    // Skip low-confidence ("possible — verify") findings: they don't warrant an
    // expensive tailored fix — they keep the canned fix + the "verify" note.
    // "Good to have" hardening keeps its canned per-host fix too.
    .filter((f) => f.confidence !== 'low' && !f.goodToHave && f.location?.file && (f.fix || f.fixPrompt))
    .sort((a, b) => (AI_SEV_RANK[b.severity] ?? 0) - (AI_SEV_RANK[a.severity] ?? 0))
    .slice(0, config.aiFixMaxPerScan);

  let capLogged = false;
  for (const f of candidates) {
    const snippet = extractSnippet(ws, f.location);
    if (!snippet) continue;
    const key = fixCacheKey(f.ruleId, snippet);
    let ai = await readFixCache(key); // cache hit → no Claude call, no usage
    if (!ai) {
      if (!(await underAiFixCap(uid))) {
        if (!capLogged) { console.log(`[claude-fix] monthly AI-fix cap reached for ${uid} — remaining findings keep canned fixes`); capLogged = true; }
        continue;
      }
      try {
        ai = await generateFix(
          { ruleId: f.ruleId, category: f.category, severity: f.severity, title: f.title, whyItMatters: f.whyItMatters, where: findingWhere(f), confidence: f.confidence },
          snippet,
        );
      } catch (e) {
        // Account-level failure (no credits / bad key / rate limit) — affects
        // every finding, so stop now and keep canned fixes for the rest.
        if (e instanceof AiFixUnavailableError) {
          console.log(`[claude-fix] AI fixes unavailable this scan — using canned fixes (${e.message})`);
          break;
        }
        throw e;
      }
      await bumpClaudeCall(uid); // one billable generation attempt (valid or not)
      if (ai) await writeFixCache(key, ai, config.aiFixModel);
    }
    if (ai) await writeAiFix(scanId, f, ai);
  }
  return getAiUsage();
}


/** A Launch Check "stranger reads your database" finding. Stable title (no count) so rechecks compare cleanly. */
function attackFinding(t: StrangerTable): Finding {
  const what = t.kind === 'collection' ? 'collection' : 'table';
  const attack = { name: t.name, kind: t.kind, count: t.count, countKind: t.countKind, openByRule: t.openByRule, reason: t.reason, personal: t.personal, personalHints: t.personalHints };
  return {
    ruleId: ATTACK_RULE_ID,
    category: 'database',
    severity: (t.count ?? 0) > 0 ? 'critical' : 'high',
    cwe: 'CWE-284',
    owasp: 'A01:2021',
    title: `Strangers can read your "${t.name}" ${what}`,
    whyItMatters: proofSentence(attack),
    location: { url: `${t.kind === 'collection' ? 'firestore' : 'supabase'}:${t.name}` },
    evidence: `${what}=${t.name}; readable=${t.count ?? 'unknown'}${t.countKind === 'estimated' ? ' (estimated)' : ''}; open_by_rule=${t.openByRule}`,
    fix: t.kind === 'collection'
      ? `Only let signed in users read "${t.name}", and only their own documents, in firestore.rules.`
      : `Turn on Row Level Security for "${t.name}" and add owner-only policies. Give the anon role no access.`,
    confidence: 'high',
    mode: 'blackbox',
    source: 'native',
    attack,
  } as Finding;
}
