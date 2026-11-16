import { existsSync, statSync } from 'node:fs';
import { buildContext, runScan as runEngine, grade as engineGrade } from 'veilguard-scanner';
import type { ScanProgress, Grade, Counts, PassedCheck } from 'veilguard-scanner';
import { buildDeepWorkspace, runDeepEngine, removeWorkspace, workspacePath, NeedsReconnectError } from './deepScan.js';
import { buildUploadWorkspace } from './uploadScan.js';
import type { ScanErrorReason } from '../../shared/src/types.js';
import { config } from '../../shared/src/config.js';
import {
  getScan,
  claimScanForRun,
  setStatus,
  updateProgress,
  writeFinding,
  finishedFields,
} from '../../shared/src/firestore.js';
import { recordMonitoringResult } from '../../shared/src/monitor.js';
import { canAttack, onLaunchScanDone } from '../../shared/src/launch.js';
import { loadDismissedKeys, fpKey } from '../../shared/src/dismissals.js';
import type { Finding } from 'veilguard-scanner';
import type { ScanJob } from '../../shared/src/types.js';

export class ScanTimeoutError extends Error {
  code = 'E_TIMEOUT';
  // `E_TIMEOUT` marker lets the client render scan-type-aware copy reliably,
  // independent of the human wording.
  constructor(ms: number) {
    super(`E_TIMEOUT: scan exceeded ${Math.round(ms / 1000)}s`);
  }
}

/**
 * The backend a URL-scanned app ships public client config for (seen by recon in
 * the page / its JS). Booleans only. Undefined when nothing was detected, so the
 * scan doc carries no `stack` field at all in that case.
 */
export function detectUrlStack(discovered?: { supabaseUrl?: string; firebaseConfig?: object }): { supabase?: boolean; firebase?: boolean } | undefined {
  const stack: { supabase?: boolean; firebase?: boolean } = {};
  if (discovered?.supabaseUrl) stack.supabase = true;
  if (discovered?.firebaseConfig) stack.firebase = true;
  return Object.keys(stack).length ? stack : undefined;
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new ScanTimeoutError(ms)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

/** Classify a failure into a coarse, client-mappable reason (drives friendly UI + retry). */
export function classifyError(err: unknown): ScanErrorReason {
  if (err instanceof ScanTimeoutError) return 'timeout';
  if (err instanceof NeedsReconnectError) return 'needs-reconnect';
  const m = err instanceof Error ? err.message : String(err);
  if (m.startsWith('target URL unreachable')) return 'unreachable';
  if (m.includes('no scannable files')) return 'empty-upload';
  if (m.includes('uploaded archive not found') || m.startsWith('repo path not found')) return 'not-found';
  return 'engine-error';
}

/** Reject early for targets we know are invalid, so they end "error" cleanly. */
function assertTargetUsable(target: { type: string; value: string }): void {
  if (target.type === 'repo') {
    if (!existsSync(target.value) || !statSync(target.value).isDirectory()) {
      throw new Error(`repo path not found: ${target.value}`);
    }
  }
}

/**
 * The worker's core: load the scan doc, claim it (idempotent), run the engine,
 * stream findings into Firestore as they arrive, then mark done — or error.
 */
export async function runScanJob(job: ScanJob): Promise<void> {
  const { scanId } = job;

  const doc = await getScan(scanId);
  if (!doc) {
    console.warn(`[worker] runScan: scan ${scanId} not found`);
    return;
  }

  const claim = await claimScanForRun(scanId);
  if (!claim.proceed) {
    console.log(`[worker] runScan: ${scanId} no-op (${claim.reason})`);
    return;
  }

  // Deep (white-box, connected) scans fetch source into an ephemeral workspace
  // that MUST be deleted no matter what — hence the finally block below.
  let workspace: string | null = null;
  let completed = false;
  let launchMeta: { backend: 'supabase' | 'firebase'; tablesChecked: number } | undefined;

  try {
    let result: { grade: Grade; score: number; counts: Counts; passed?: PassedCheck[]; stack?: { supabase?: boolean; firebase?: boolean; firebaseRulesInRepo?: boolean }; aiUsage?: { model: string; calls: number; inputTokens: number; outputTokens: number; estCostUsd: number } };
    // Informational, non-secret notes about how the scan ran (surfaced to the UI).
    const notes: string[] = [];

    if (doc.type === 'deep') {
      if (!doc.ownerUid) throw new Error('deep scan requires an owner');
      // Rule 1, checked again right before any attack: paid, consented, connected.
      if (doc.origin === 'launch') {
        const gate = await canAttack(doc.ownerUid, doc.appId ?? '', { skipWindow: true });
        if (!gate.ok) throw new Error(`launch check not allowed: ${gate.reason}`);
      }
      // Record the workspace path BEFORE building it, so the finally block
      // always cleans up even if buildDeepWorkspace throws mid-fetch.
      workspace = workspacePath(scanId);
      // Deep/upload scans clone + parse a whole codebase — give them the long budget.
      const built = await withTimeout(buildDeepWorkspace(scanId, doc.ownerUid, doc), config.deepScanTimeoutMs);
      notes.push(...(built.notes ?? []));
      if (built.historyTruncated) notes.push('History too large, so we scanned your current files only (git history skipped).');
      result = await withTimeout(runDeepEngine(scanId, workspace, doc, built.stranger, built.splinter), config.deepScanTimeoutMs);
      if (built.launchMeta) launchMeta = built.launchMeta;
      notes.push(...((result as { notes?: string[] }).notes ?? []));
    } else if (doc.type === 'upload') {
      if (!doc.ownerUid) throw new Error('upload scan requires an owner');
      // Same ephemeral-workspace contract as deep: set the path first so the
      // finally always wipes the extracted (uploaded) source, then white-box it.
      workspace = workspacePath(scanId);
      await withTimeout(buildUploadWorkspace(scanId, doc), config.deepScanTimeoutMs);
      result = await withTimeout(runDeepEngine(scanId, workspace, doc), config.deepScanTimeoutMs);
      notes.push(...((result as { notes?: string[] }).notes ?? []));
    } else {
      assertTargetUsable(doc.target);
      const ctx = await withTimeout(buildContext(doc.target), config.scanTimeoutMs);
      // A URL target that never responded is an error, not an empty pass.
      if (doc.target.type === 'url' && ctx.http && !ctx.http.reachable) {
        throw new Error(`target URL unreachable: ${doc.target.value}`);
      }
      // Findings the owner marked "not an issue" for this app: stored flagged, never graded.
      const dismissed = await loadDismissedKeys(doc.ownerUid, doc);
      const findings: Finding[] = [];
      result = await withTimeout(
        runEngine(ctx, {
          skipEngines: true,
          onFinding: (finding) => {
            findings.push(finding);
            return writeFinding(scanId, finding, dismissed);
          },
          onProgress: (progress: ScanProgress) => updateProgress(scanId, progress),
        }),
        config.scanTimeoutMs,
      );
      // Recon already saw which backend the page ships config for. Keep only the
      // non-secret booleans (never the URL/keys) so onboarding can skip "What's
      // your backend?" when we already know.
      const urlStack = detectUrlStack(ctx.discovered);
      if (urlStack) result = { ...result, stack: urlStack };
      if (dismissed.size) {
        const g = engineGrade(findings.filter((f) => !dismissed.has(fpKey(f))));
        result = { ...result, grade: g.grade, score: g.score, counts: { ...g.counts, passed: result.counts.passed } };
      }
    }

    await setStatus(scanId, 'done', {
      grade: result.grade,
      score: result.score,
      counts: result.counts,
      ...(result.passed ? { passed: result.passed } : {}),
      ...(result.stack ? { stack: result.stack } : {}),
      ...(result.aiUsage ? { aiUsage: result.aiUsage } : {}),
      ...(notes.length ? { notes } : {}),
      ...(launchMeta ? { launch: launchMeta } : {}),
      ...finishedFields(),
    });
    console.log(`[worker] runScan: ${scanId} done — grade ${result.grade}, ${result.counts.critical} critical`);
    completed = true;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const errorReason = classifyError(err);
    await setStatus(scanId, 'error', { error: message, errorReason, ...finishedFields() });
    console.error(`[worker] runScan: ${scanId} error (${errorReason}) — ${message}`);
  } finally {
    // Guaranteed cleanup: the user's source never outlives the scan, even on
    // error/timeout. Source is never written to Firestore — only findings.
    if (workspace) removeWorkspace(workspace);
  }

  // Monitoring diff/alert runs AFTER cleanup — it reads findings from Firestore,
  // never the workspace, so it must not delay (or depend on) the source teardown.
  if (completed && doc.origin === 'monitor') {
    await recordMonitoringResult(scanId);
  }
  // Launch Check: turn the finished run into proof, one prompt, Fixed / Not yet.
  if (doc.origin === 'launch') {
    const finished = await getScan(scanId).catch(() => null);
    await onLaunchScanDone(finished ?? doc, completed);
  }
}
