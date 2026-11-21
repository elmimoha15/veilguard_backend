import type { Express, Request, Response } from 'express';
import { config } from '../../shared/src/config.js';
import { getScan, getUser, createDeepScanDoc } from '../../shared/src/firestore.js';
import { createLaunchCheckout, isConnectionError } from '../../shared/src/polar.js';
import type { Queue } from '../../shared/src/queue.js';
import { BRAND } from '../../shared/src/emails/brand.js';
import {
  CONSENT_TEXT,
  canAttack,
  ensureLaunch,
  finalizeRun,
  findApp,
  getLaunch,
  getRun,
  grantLaunch,
  launchRef,
  recordConsent,
  runsLeftToday,
  takeRunSlot,
  type LaunchCheck,
  type LaunchRun,
} from '../../shared/src/launch.js';
import { TOOL_KEYS, toolKey } from '../../shared/src/launch-prompt.js';
import { requireAuth, AuthError } from './auth.js';
import { safeNext } from './billing.js';
import { rateLimit } from './rate-limit.js';
import { checkEligibility } from './launchEligibility.js';
import { pdfToBuffer, header, hairline, ensureSpace, contentWidth, fmtDate, MARGIN, type PdfResult } from './scanReport.js';
import type { HttpResult } from './createScan.js';

/**
 * Launch Check HTTP surface (all owner-only, POST + auth like the rest of the API):
 *   prepare → consent → checkout → (webhook grants) → run → result → "Check my fix" → report.
 * Every attack goes through `canAttack` (rule 1), here and again in the worker.
 */

async function withUid(authHeader: string | undefined, fn: (uid: string, email?: string) => Promise<HttpResult>): Promise<HttpResult> {
  try {
    const { uid, email } = await requireAuth(authHeader);
    return await fn(uid, email);
  } catch (e) {
    if (e instanceof AuthError) return { status: e.status, body: { error: e.message, code: e.code } };
    console.error('[launch]', e);
    return { status: 500, body: { error: 'Something went wrong on our side. Please try again.' } };
  }
}

const appIdOf = (body: unknown): string | null => {
  const v = (body as { appId?: unknown })?.appId;
  return typeof v === 'string' && v.length > 0 && v.length <= 128 ? v : null;
};

/** What the Launch page shows next to the live doc: limits and the consent wording. */
function extras(l: LaunchCheck) {
  return {
    priceUsd: config.launchPriceUsd,
    recheckDays: config.launchRecheckDays,
    runsLeftToday: runsLeftToday(l),
    consentText: CONSENT_TEXT,
    consentVersion: config.launchConsentVersion,
    tools: TOOL_KEYS,
  };
}

/** POST /launch/prepare { appId } — confirm we can test this app (connection matches the live app). No attack runs. */
export async function handlePrepare(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const rl = rateLimit(`launch-prepare|${uid}`, 10, 60_000);
    if (!rl.allowed) return { status: 429, body: { error: 'Too many checks. Try again in a minute.' } };
    const app = await findApp(uid, appId);
    if (!app) return { status: 404, body: { error: 'app not found' } };
    const l = await ensureLaunch(uid, app);
    const e = await checkEligibility(uid, app);
    // Default the prompt's tool from onboarding when there's exactly one answer.
    const built = ((await getUser(uid)) as { onboarding?: { builtWith?: string[] } } | null)?.onboarding?.builtWith ?? [];
    const tool = l.tool ?? (built.length === 1 ? toolKey(built[0]) : null);
    const now = new Date().toISOString();
    await launchRef(uid, appId).set(
      { backend: e.backend, eligible: e.eligible, ineligibleReason: e.reason, connections: e.connections, checkedAt: now, tool, appName: app.name, appUrl: app.url ?? null, updatedAt: now },
      { merge: true },
    );
    const fresh = (await getLaunch(uid, appId))!;
    return { status: 200, body: { launch: fresh, ...extras(fresh) } };
  });
}

/** POST /launch/consent { appId, ownsApp, authorizeTesting, textVersion } */
export async function handleConsent(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    const b = (body ?? {}) as { ownsApp?: unknown; authorizeTesting?: unknown; textVersion?: unknown };
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    if (b.ownsApp !== true || b.authorizeTesting !== true) return { status: 400, body: { error: 'Please tick the box to confirm you own the app and allow the test.' } };
    if (b.textVersion !== config.launchConsentVersion) return { status: 409, body: { error: 'The wording changed. Please reload the page and confirm again.' } };
    const l = await getLaunch(uid, appId);
    if (!l) return { status: 404, body: { error: 'start by connecting your app' } };
    if (!l.eligible) return { status: 409, body: { error: 'We need to confirm we can test this app first.' } };
    const consentId = await recordConsent(uid, l, { ownsApp: true, authorizeTesting: true, textVersion: b.textVersion });
    return { status: 200, body: { ok: true, consentId } };
  });
}

/** POST /launch/checkout { appId, next? } — one-time Polar checkout. Only the webhook grants. */
export async function handleCheckout(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid, email) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const l = await getLaunch(uid, appId);
    if (!l?.eligible) return { status: 409, body: { error: 'We need to confirm we can test this app first.' } };
    if (!l.consentId) return { status: 409, body: { error: 'Please confirm you own the app first.' } };
    if (l.entitlement?.status === 'active') return { status: 409, body: { error: 'This app already has a Launch Check.' } };
    // Comp (owner/testing) accounts: the same verified-email allowlist that gives
    // free Guard also grants the Launch Check, with no checkout. Rule 1 (consent,
    // connection, eligibility) still applies on every run.
    if (email && config.compGuardEmails.includes(email.toLowerCase())) {
      const app = await findApp(uid, appId);
      if (!app) return { status: 404, body: { error: 'not found' } };
      await grantLaunch(uid, app, { source: 'comp' });
      return { status: 200, body: { granted: true } };
    }
    if (!config.polarConfigured || config.launchProductIds.length === 0) return { status: 503, body: { error: 'billing is not configured' } };
    const next = safeNext((body as { next?: unknown })?.next ?? `/launch?app=${encodeURIComponent(appId)}`);
    const successUrl = `${config.frontendUrl}/billing/success?next=${encodeURIComponent(next)}`;
    try {
      return { status: 200, body: { url: await createLaunchCheckout(uid, email, appId, successUrl) } };
    } catch (e) {
      if (isConnectionError(e)) return { status: 503, body: { error: 'Checkout is not available right now. Try again shortly.' } };
      throw e;
    }
  });
}

/** POST /launch/tool { appId, tool } — which AI tool the prompt is written for. */
export async function handleTool(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    const tool = (body as { tool?: unknown })?.tool;
    if (!appId || typeof tool !== 'string' || !(TOOL_KEYS.includes(tool) || tool === 'other')) return { status: 400, body: { error: 'appId and a known tool are required' } };
    const l = await getLaunch(uid, appId);
    if (!l) return { status: 404, body: { error: 'not found' } };
    await launchRef(uid, appId).set({ tool, updatedAt: new Date().toISOString() }, { merge: true });
    const run = l.lastRunScanId ? await finalizeRun(uid, appId, l.lastRunScanId) : null;
    return { status: 200, body: { ok: true, run } };
  });
}

/** POST /launch/public { appId, table, isPublic } — "Should anyone on the internet be able to see this?" */
export async function handlePublicChoice(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    const b = (body ?? {}) as { table?: unknown; isPublic?: unknown };
    if (!appId || typeof b.table !== 'string' || !/^[A-Za-z0-9_-]{1,63}$/.test(b.table) || typeof b.isPublic !== 'boolean') {
      return { status: 400, body: { error: 'appId, table and isPublic are required' } };
    }
    const l = await getLaunch(uid, appId);
    if (!l?.lastRunScanId) return { status: 404, body: { error: 'run the test first' } };
    const run = await getRun(uid, appId, l.lastRunScanId);
    if (!run?.proofs.some((p) => p.table.toLowerCase() === (b.table as string).toLowerCase())) return { status: 404, body: { error: 'unknown table' } };
    await launchRef(uid, appId).set({ publicByChoice: { [b.table.toLowerCase()]: { public: b.isPublic, at: new Date().toISOString() } }, updatedAt: new Date().toISOString() }, { merge: true });
    return { status: 200, body: { ok: true, run: await finalizeRun(uid, appId, l.lastRunScanId) } };
  });
}

/** POST /launch/refresh { appId } — rebuild the latest result (e.g. after marking a finding "not a problem"). */
export async function handleRefresh(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const l = await getLaunch(uid, appId);
    if (!l?.lastRunScanId) return { status: 404, body: { error: 'run the test first' } };
    return { status: 200, body: { ok: true, run: await finalizeRun(uid, appId, l.lastRunScanId) } };
  });
}

/**
 * POST /launch/run { appId } — first attack, or "Check my fix". Rule 1, then the
 * daily limit, then a deep scan tagged origin:'launch' over the connected sources
 * + live URL. Returns the scanId so the page streams progress like any scan.
 */
export async function handleRun(body: unknown, queue: Queue, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const gate = await canAttack(uid, appId);
    if (!gate.ok) return { status: 403, body: { error: refusalText(gate.reason), code: gate.reason } };
    const l = gate.launch;
    if (l.lastRun?.status === 'running') {
      const s = await getScan(l.lastRun.scanId);
      if (s && (s.status === 'queued' || s.status === 'running')) return { status: 409, body: { error: 'A test is already running.', scanId: s.id } };
    }
    if (!(await takeRunSlot(uid, appId))) return { status: 429, body: { error: `You can run ${config.launchRunsPerDay} checks a day. Try again tomorrow.`, code: 'daily_limit' } };

    const app = await findApp(uid, appId);
    const scanId = await createDeepScanDoc(
      uid,
      {
        github: !!l.connections.githubRepo,
        githubRepo: l.connections.githubRepo,
        supabase: l.backend === 'supabase' && !l.connections.supabaseRepoRef,
        ...(l.backend === 'firebase' ? { firebase: true } : {}),
        ...(l.connections.supabaseRepoRef ? { supabaseRepoRef: l.connections.supabaseRepoRef } : {}),
        url: app?.url ?? l.appUrl ?? undefined,
      } as { github?: boolean; githubRepo?: string; supabase?: boolean; supabaseRepoRef?: string; url?: string },
      { origin: 'launch', appId },
    );
    const now = new Date().toISOString();
    await launchRef(uid, appId).set(
      { firstRunScanId: l.firstRunScanId ?? scanId, lastRunScanId: scanId, runs: l.runs + 1, lastRun: { scanId, status: 'running', at: now }, updatedAt: now },
      { merge: true },
    );
    await queue.enqueue({ scanId });
    return { status: 202, body: { scanId, kind: l.runs === 0 ? 'first' : 'recheck' } };
  });
}

export function refusalText(reason: string): string {
  switch (reason) {
    case 'no_entitlement': return 'This app does not have a Launch Check yet.';
    case 'refunded': return 'This Launch Check was refunded.';
    case 'no_consent': return 'Please confirm you own the app first.';
    case 'not_eligible': return 'We need to confirm we can test this app first.';
    case 'not_connected': return 'Your connection was removed. Connect it again to keep testing.';
    case 'window_over': return `Your ${config.launchRecheckDays} days of checks have ended.`;
    default: return 'Start by connecting your app.';
  }
}

/* -------------------------------------------------------------------------- */
/* Launch report (only when every break-in attempt failed)                     */
/* -------------------------------------------------------------------------- */

export interface LaunchReportModel {
  appName: string;
  appUrl: string | null;
  testedAt: string;
  tested: string[];
  publicByChoice: string[];
  ownerDismissed: string[];
}

export function launchReportModel(l: LaunchCheck, run: LaunchRun, tablesChecked: number | null): LaunchReportModel {
  const what = l.backend === 'firebase' ? 'collection' : 'table';
  const tested: string[] = [];
  if (run.tested.database) tested.push(`A stranger reading your database: we tried to read ${tablesChecked ?? 'every'} ${what}${tablesChecked === 1 ? '' : 's'} without signing in, using only the public key your app already shares with every visitor.`);
  if (run.tested.code) tested.push('Your code: leaked secret keys, missing login checks on server routes, injection risks, unchecked payment webhooks and risky settings.');
  if (run.tested.outside) tested.push('Your live site: secret keys in the code sent to visitors, files that should never be public, and browser settings.');
  return { appName: l.appName, appUrl: l.appUrl, testedAt: run.testedAt, tested, publicByChoice: run.publicTables, ownerDismissed: run.ownerDismissed };
}

function renderLaunchPdf(m: LaunchReportModel): Promise<Buffer> {
  return pdfToBuffer((doc) => {
    header(doc, `Launch report · ${m.appName}`);
    doc.font('Helvetica-Bold').fontSize(22).fillColor('#16A34A').text('All break in attempts failed', MARGIN, doc.y, { width: contentWidth(doc) });
    doc.font('Helvetica').fontSize(11).fillColor(BRAND.muted).text(`Tested on ${fmtDate(m.testedAt)}${m.appUrl ? ` · ${m.appUrl}` : ''}`, MARGIN, doc.y + 4, { width: contentWidth(doc) });
    hairline(doc, 14, 18);
    doc.font('Helvetica-Bold').fontSize(13).fillColor(BRAND.ink).text('What we tested', MARGIN, doc.y);
    doc.moveDown(0.5);
    for (const t of m.tested) {
      ensureSpace(doc, 40);
      doc.font('Helvetica').fontSize(10.5).fillColor(BRAND.text).text(`•  ${t}`, MARGIN, doc.y, { width: contentWidth(doc), lineGap: 1.5 });
      doc.moveDown(0.4);
    }
    if (m.publicByChoice.length) {
      hairline(doc, 10, 14);
      doc.font('Helvetica-Bold').fontSize(13).fillColor(BRAND.ink).text('Public by choice', MARGIN, doc.y);
      doc.font('Helvetica').fontSize(10.5).fillColor(BRAND.muted).text(`The owner chose to let anyone see: ${m.publicByChoice.join(', ')}.`, MARGIN, doc.y + 3, { width: contentWidth(doc) });
    }
    if (m.ownerDismissed.length) {
      hairline(doc, 10, 14);
      doc.font('Helvetica-Bold').fontSize(13).fillColor(BRAND.ink).text('Marked not a problem by the owner', MARGIN, doc.y);
      doc.moveDown(0.3);
      for (const t of m.ownerDismissed) doc.font('Helvetica').fontSize(10.5).fillColor(BRAND.muted).text(`•  ${t}`, MARGIN, doc.y, { width: contentWidth(doc) });
    }
    hairline(doc, 16, 12);
    doc.font('Helvetica').fontSize(9).fillColor(BRAND.label).text(
      'This report covers the tests listed above, on the date shown. It is not a guarantee that the app cannot be attacked, and it is not an audit or certification. Generated by Veilguard · veilguard.dev',
      MARGIN, doc.y, { width: contentWidth(doc) },
    );
  });
}

/** POST /launch/report { appId } — the PDF (only once all clear). */
export async function handleLaunchReport(body: unknown, authHeader: string | undefined): Promise<PdfResult> {
  const r = await withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const l = await getLaunch(uid, appId);
    if (!l?.allClearAt || !l.lastRunScanId) return { status: 409, body: { error: 'The report is ready once every break in attempt fails.' } };
    const run = await getRun(uid, appId, l.lastRunScanId);
    if (!run?.allClear) return { status: 409, body: { error: 'The report is ready once every break in attempt fails.' } };
    const scan = await getScan(l.lastRunScanId);
    const pdf = await renderLaunchPdf(launchReportModel(l, run, scan?.launch?.tablesChecked ?? null));
    return { status: 200, body: { pdf: pdf.toString('base64') } };
  });
  if (r.status !== 200) return r;
  return { status: 200, pdf: Buffer.from((r.body as { pdf: string }).pdf, 'base64'), filename: 'veilguard-launch-report.pdf' };
}

/* -------------------------------------------------------------------------- */
/* Route wiring (shared by createApiApp and the dev server)                    */
/* -------------------------------------------------------------------------- */

export function registerLaunchRoutes(app: Express, queue: Queue): void {
  const post = (path: string, handler: (body: unknown, auth: string | undefined) => Promise<HttpResult>) =>
    app.post(path, async (req: Request, res: Response) => {
      const r = await handler(req.body, req.headers.authorization);
      res.status(r.status).json(r.body);
    });
  post('/launch/prepare', handlePrepare);
  post('/launch/consent', handleConsent);
  post('/launch/checkout', handleCheckout);
  post('/launch/tool', handleTool);
  post('/launch/public', handlePublicChoice);
  post('/launch/refresh', handleRefresh);
  post('/launch/run', (body, auth) => handleRun(body, queue, auth));
  app.post('/launch/report', async (req: Request, res: Response) => {
    const r = await handleLaunchReport(req.body, req.headers.authorization);
    if ('pdf' in r) res.status(200).type('application/pdf').setHeader('Content-Disposition', `attachment; filename="${r.filename}"`).send(r.pdf);
    else res.status(r.status).json(r.body);
  });
}
