import type { Express, Request, Response } from 'express';
import { config } from '../../shared/src/config.js';
import { createVerifiedCheckout, isConnectionError } from '../../shared/src/polar.js';
import {
  ensureVerification,
  findApp,
  getVerification,
  getVerificationBySlug,
  ownershipSubject,
  publicView,
  refreshVerification,
  verificationRef,
  type Ownership,
  type PublicStatus,
  type VerificationDoc,
} from '../../shared/src/verification.js';
import { requireAuth, AuthError } from './auth.js';
import { safeNext } from './billing.js';
import { clientIp } from './client-ip.js';
import { rateLimit } from './rate-limit.js';
import { checkHostProof, checkRepoProof, txtValue } from './verificationOwnership.js';
import type { HttpResult } from './createScan.js';

/**
 * Verified (pivot Phase 1) HTTP surface. Owner endpoints are POST + auth like the
 * rest of the API; the public page data and the badge are GET + anonymous and
 * expose only the safe public projection (never findings or open-issue counts).
 */

async function withUid(authHeader: string | undefined, fn: (uid: string, email?: string) => Promise<HttpResult>): Promise<HttpResult> {
  try {
    const { uid, email } = await requireAuth(authHeader);
    return await fn(uid, email);
  } catch (e) {
    if (e instanceof AuthError) return { status: e.status, body: { error: e.message, code: e.code } };
    throw e;
  }
}

const appIdOf = (body: unknown): string | null => {
  const v = (body as { appId?: unknown })?.appId;
  return typeof v === 'string' && v.length > 0 && v.length <= 128 ? v : null;
};

/** What the owner's app hub needs: the doc (minus internals) + how to prove ownership. */
function ownerView(d: VerificationDoc, app: { url?: string; githubRepo?: string }) {
  const { refundedOrderIds: _r, upkeepWarnedFor: _w, ...rest } = d;
  const subject = ownershipSubject(app);
  return {
    ...rest,
    proof: app.url
      ? {
          kind: 'host' as const,
          subject,
          dnsName: `_veilguard.${subject}`,
          dnsValue: txtValue(d.ownershipToken),
          metaTag: `<meta name="veilguard-verification" content="${d.ownershipToken}">`,
          wellKnownUrl: `https://${subject}/.well-known/veilguard.txt`,
          wellKnownBody: d.ownershipToken,
        }
      : { kind: 'repo' as const, subject },
    includedDays: config.verifiedIncludedDays,
  };
}

/** POST /verification/start { appId } — create (idempotently) and return the app's verification. */
export async function handleStartVerification(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const { app } = await findApp(uid, appId);
    if (!app) return { status: 404, body: { error: 'app not found' } };
    await ensureVerification(uid, app);
    const d = (await refreshVerification(uid, appId)) ?? (await getVerification(uid, appId))!;
    return { status: 200, body: ownerView(d, app) };
  });
}

/** POST /verification/ownership/check { appId } — look for the proof now; on success, record it. */
export async function handleCheckOwnership(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const rl = rateLimit(`ownership|${uid}`, 10, 60_000);
    if (!rl.allowed) return { status: 429, body: { error: 'Too many checks. Try again in a minute.', retryAfterMs: rl.retryAfterMs } };
    const { app } = await findApp(uid, appId);
    if (!app) return { status: 404, body: { error: 'app not found' } };
    const d = await ensureVerification(uid, app);
    const subject = ownershipSubject(app);
    const proof = app.url ? await checkHostProof(app.url, subject, d.ownershipToken) : await checkRepoProof(uid, subject);
    if (!proof.ok) {
      const fresh = (await getVerification(uid, appId))!;
      return { status: 200, body: { ok: false, verification: ownerView(fresh, app) } };
    }
    const now = new Date().toISOString();
    const ownership: Ownership = { method: proof.method, subject, verifiedAt: now, lastCheckedAt: now, failures: 0 };
    await verificationRef(uid, appId).set({ ownership, updatedAt: now }, { merge: true });
    const updated = (await refreshVerification(uid, appId))!;
    return { status: 200, body: { ok: true, method: proof.method, verification: ownerView(updated, app) } };
  });
}

/** POST /verification/refresh { appId } — recompute from the latest scans (after the owner re-scans). */
export async function handleRefreshVerification(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const { app } = await findApp(uid, appId);
    if (!app) return { status: 404, body: { error: 'app not found' } };
    const d = await refreshVerification(uid, appId);
    if (!d) return { status: 404, body: { error: 'verification not started' } };
    return { status: 200, body: ownerView(d, app) };
  });
}

/** POST /verification/settings { appId, public } — the owner can hide the public page. */
export async function handleVerificationSettings(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid) => {
    const appId = appIdOf(body);
    const pub = (body as { public?: unknown })?.public;
    if (!appId || typeof pub !== 'boolean') return { status: 400, body: { error: 'appId and public (boolean) are required' } };
    const d = await getVerification(uid, appId);
    if (!d?.slug) return { status: 404, body: { error: 'verification not started' } };
    await verificationRef(uid, appId).set({ public: pub, updatedAt: new Date().toISOString() }, { merge: true });
    return { status: 200, body: { ok: true, public: pub } };
  });
}

/**
 * POST /verification/checkout { appId, next? } — hosted one-time Polar checkout
 * for Verified on this app. The entitlement is granted ONLY by the order.paid
 * webhook, never here.
 */
export async function handleVerifiedCheckout(body: unknown, authHeader: string | undefined): Promise<HttpResult> {
  return withUid(authHeader, async (uid, email) => {
    if (!config.polarConfigured || config.verifiedProductIds.length === 0) {
      return { status: 503, body: { error: 'billing is not configured' } };
    }
    const appId = appIdOf(body);
    if (!appId) return { status: 400, body: { error: 'appId is required' } };
    const { app } = await findApp(uid, appId);
    if (!app) return { status: 404, body: { error: 'app not found' } };
    await ensureVerification(uid, app);
    const next = safeNext((body as { next?: unknown })?.next);
    const successUrl = `${config.frontendUrl}/billing/success?next=${encodeURIComponent(next)}`;
    try {
      return { status: 200, body: { url: await createVerifiedCheckout(uid, email, appId, successUrl) } };
    } catch (e) {
      if (isConnectionError(e)) return { status: 503, body: { error: 'Billing is temporarily unavailable. Try again shortly.' } };
      throw e;
    }
  });
}

/** GET /public/verification/:slug — the public page's data. 404 when unknown or hidden. */
export async function handlePublicVerification(slug: string): Promise<HttpResult> {
  const d = await getVerificationBySlug(slug);
  if (!d || d.public === false) return { status: 404, body: { error: 'not found' } };
  return { status: 200, body: publicView(d) };
}

/* -------------------------------------------------------------------------- */
/* Badge                                                                       */
/* -------------------------------------------------------------------------- */

const escapeXml = (s: string) => s.replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' })[c]!);
const shortDate = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' }) : '');

export function badgeText(status: PublicStatus | 'unknown', testedAt: string | null): string {
  if (status === 'verified') return testedAt ? `Tested ${shortDate(testedAt)}` : 'Verified';
  if (status === 'expired') return 'Verification expired';
  return 'Not currently verified';
}

/** A small two-part SVG badge. No dependencies; widths are estimated from text length. */
export function renderBadge(status: PublicStatus | 'unknown', testedAt: string | null): string {
  const left = 'Veilguard';
  const right = badgeText(status, testedAt);
  const charW = 6.6;
  const lw = Math.round(left.length * charW + 20);
  const rw = Math.round(right.length * charW + 20);
  const w = lw + rw;
  const color = status === 'verified' ? '#16A34A' : status === 'expired' ? '#B45309' : '#6B7280';
  const label = `${left}: ${right}`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="22" viewBox="0 0 ${w} 22" role="img" aria-label="${escapeXml(label)}">`,
    `<title>${escapeXml(label)}</title>`,
    `<rect width="${w}" height="22" rx="5" fill="${color}"/>`,
    `<rect width="${lw}" height="22" rx="5" fill="#0A0A0A"/>`,
    `<rect x="${lw - 5}" width="5" height="22" fill="#0A0A0A"/>`,
    `<g fill="#fff" font-family="-apple-system,Inter,Segoe UI,Helvetica,Arial,sans-serif" font-size="11" font-weight="600">`,
    `<text x="10" y="15">${escapeXml(left)}</text>`,
    `<text x="${lw + 10}" y="15">${escapeXml(right)}</text>`,
    `</g></svg>`,
  ].join('');
}

/** GET /badge/:slug.svg — always an image (unknown/hidden slugs render "Not currently verified"). */
export async function handleBadge(slug: string): Promise<{ svg: string }> {
  const d = await getVerificationBySlug(slug);
  if (!d || d.public === false) return { svg: renderBadge('unknown', null) };
  return { svg: renderBadge(d.publicStatus, d.publicTestedAt) };
}

/* -------------------------------------------------------------------------- */
/* Route wiring (shared by createApiApp and the dev server)                    */
/* -------------------------------------------------------------------------- */

export function registerVerificationRoutes(app: Express): void {
  const owner = (path: string, handler: (body: unknown, auth: string | undefined) => Promise<HttpResult>) =>
    app.post(path, async (req: Request, res: Response) => {
      const r = await handler(req.body, req.headers.authorization);
      res.status(r.status).json(r.body);
    });
  owner('/verification/start', handleStartVerification);
  owner('/verification/ownership/check', handleCheckOwnership);
  owner('/verification/refresh', handleRefreshVerification);
  owner('/verification/settings', handleVerificationSettings);
  owner('/verification/checkout', handleVerifiedCheckout);

  app.get('/public/verification/:slug', async (req: Request, res: Response) => {
    const rl = rateLimit(`pubver|${clientIp(req)}`, 60, 60_000);
    if (!rl.allowed) return void res.status(429).json({ error: 'too many requests' });
    const r = await handlePublicVerification(String(req.params.slug ?? ''));
    res.setHeader('Cache-Control', 'public, max-age=60');
    if (!(r.body as { indexable?: boolean }).indexable) res.setHeader('X-Robots-Tag', 'noindex');
    res.status(r.status).json(r.body);
  });

  app.get('/badge/:file', async (req: Request, res: Response) => {
    const slug = String(req.params.file ?? '').replace(/\.svg$/i, '');
    const { svg } = await handleBadge(slug);
    res
      .status(200)
      .type('image/svg+xml')
      .setHeader('Cache-Control', 'public, max-age=300')
      .setHeader('X-Robots-Tag', 'noindex')
      // Embedded on other sites: allow cross-origin image use.
      .setHeader('Cross-Origin-Resource-Policy', 'cross-origin')
      .send(svg);
  });
}
