/**
 * Verified (pivot Phase 1) — pure logic: what blocks, the state machine order, the
 * public projection (72h grace, "not currently verified" wording), indexing,
 * scope labels, slugs and config defaults. No Firestore needed.
 */
import { describe, it, expect, afterEach } from 'vitest';
import {
  isBlocking,
  computeVerification,
  projectPublic,
  isIndexable,
  scopeLabel,
  checksFor,
  makeSlug,
  requiredLenses,
  type ComputeInput,
  type PublicState,
} from '../shared/src/verification.js';
import { config } from '../shared/src/config.js';
import { hasMetaTag, originOf } from '../functions/src/verificationOwnership.js';
import { renderBadge, badgeText } from '../functions/src/verification.js';
import type { RegistryApp, ScanDoc } from '../shared/src/types.js';

const NOW = Date.parse('2026-11-15T12:00:00Z');
const H = 3600_000;
const D = 24 * H;
const iso = (t: number) => new Date(t).toISOString();

const base = (over: Partial<ComputeInput> = {}): ComputeInput => ({
  now: NOW,
  ownershipOk: true,
  entitled: true,
  upkeepActive: false,
  includedUntil: iso(NOW + 60 * D),
  required: ['outside'],
  results: { outside: { scanId: 's1', finishedAt: iso(NOW - H), blocking: 0 } },
  staleMs: 30 * D,
  ...over,
});

describe('isBlocking', () => {
  const none = new Set<string>();
  it('blocks critical/high at high or medium confidence', () => {
    expect(isBlocking({ severity: 'critical', confidence: 'high' }, none)).toBe(true);
    expect(isBlocking({ severity: 'high', confidence: 'medium' }, none)).toBe(true);
  });
  it('does not block low-confidence, medium/low severity, or good-to-have', () => {
    expect(isBlocking({ severity: 'critical', confidence: 'low' }, none)).toBe(false);
    expect(isBlocking({ severity: 'medium', confidence: 'high' }, none)).toBe(false);
    expect(isBlocking({ severity: 'high', confidence: 'high', goodToHave: true }, none)).toBe(false);
    expect(isBlocking({ severity: 'high', confidence: 'high', ruleId: 'WEB_CONFIG_MISSING_CSP' }, none)).toBe(false);
  });
  it('an owner dismissal alone still blocks; an APPROVED dismissal clears it', () => {
    const f = { severity: 'critical', confidence: 'high', dismissed: true, fpKey: 'k1' };
    expect(isBlocking(f, none)).toBe(true);
    expect(isBlocking(f, new Set(['k1']))).toBe(false);
    expect(isBlocking({ ...f, dismissed: false }, new Set(['k1']))).toBe(true);
  });
});

describe('computeVerification (state machine)', () => {
  it('verified when owned, entitled, tested and clean', () => {
    const r = computeVerification(base());
    expect(r.status).toBe('verified');
    expect(r.reason).toBeNull();
    expect(r.lenses).toEqual(['outside']);
  });
  it('unverified without ownership, then without entitlement (in that order)', () => {
    expect(computeVerification(base({ ownershipOk: false, entitled: false })).reason).toBe('no_ownership');
    expect(computeVerification(base({ entitled: false })).reason).toBe('no_entitlement');
  });
  it('unverified when a required lens was never tested', () => {
    const r = computeVerification(base({ required: ['outside', 'code'] }));
    expect(r).toMatchObject({ status: 'unverified', reason: 'not_tested' });
  });
  it('issues_found when any tested lens has a blocking finding (count only)', () => {
    const r = computeVerification(base({
      required: ['outside', 'code'],
      results: { outside: { scanId: 'a', finishedAt: iso(NOW), blocking: 0 }, code: { scanId: 'b', finishedAt: iso(NOW), blocking: 2 } },
    }));
    expect(r).toMatchObject({ status: 'issues_found', reason: 'blocking', blocking: 2 });
  });
  it('expired when a lens is stale', () => {
    const r = computeVerification(base({ results: { outside: { scanId: 's', finishedAt: iso(NOW - 31 * D), blocking: 0 } } }));
    expect(r).toMatchObject({ status: 'expired', reason: 'stale' });
  });
  it('expired after the included period on a free account; a paid plan keeps it verified', () => {
    expect(computeVerification(base({ includedUntil: iso(NOW - D) }))).toMatchObject({ status: 'expired', reason: 'upkeep_ended' });
    expect(computeVerification(base({ includedUntil: iso(NOW - D), upkeepActive: true })).status).toBe('verified');
  });
  it('blocking wins over staleness (owner must fix first)', () => {
    const r = computeVerification(base({ results: { outside: { scanId: 's', finishedAt: iso(NOW - 40 * D), blocking: 1 } } }));
    expect(r.status).toBe('issues_found');
  });
});

describe('projectPublic (grace window + wording)', () => {
  const graceMs = 72 * H;
  const verifiedPrev: PublicState = { publicStatus: 'verified', publicTestedAt: iso(NOW - 2 * D), publicLenses: ['outside'], graceUntil: null };
  const issues = computeVerification(base({ results: { outside: { scanId: 'x', finishedAt: iso(NOW), blocking: 1 } } }));

  it('a new blocking finding keeps the public side verified for the grace window and flags the owner email once', () => {
    const p = projectPublic(verifiedPrev, issues, NOW, graceMs);
    expect(p).toMatchObject({ publicStatus: 'verified', publicTestedAt: verifiedPrev.publicTestedAt, issuesStarted: true, lapsed: false });
    expect(p.graceUntil).toBe(iso(NOW + graceMs));
    // A later refresh inside the window keeps the same deadline and does not re-email.
    const again = projectPublic({ ...p }, issues, NOW + 10 * H, graceMs);
    expect(again).toMatchObject({ publicStatus: 'verified', graceUntil: p.graceUntil, issuesStarted: false, lapsed: false });
  });
  it('after the grace window the public side reads "not_verified" (never "issues found")', () => {
    const during = projectPublic(verifiedPrev, issues, NOW, graceMs);
    const after = projectPublic(during, issues, NOW + graceMs + 1, graceMs);
    expect(after).toMatchObject({ publicStatus: 'not_verified', lapsed: true, graceUntil: null });
  });
  it('fixing within the window returns to verified and clears the grace', () => {
    const during = projectPublic(verifiedPrev, issues, NOW, graceMs);
    const fixed = projectPublic(during, computeVerification(base()), NOW + 5 * H, graceMs);
    expect(fixed).toMatchObject({ publicStatus: 'verified', graceUntil: null, lapsed: false });
  });
  it('non-finding losses (expiry, refund, ownership) show immediately, no grace', () => {
    const expired = projectPublic(verifiedPrev, computeVerification(base({ includedUntil: iso(NOW - D) })), NOW, graceMs);
    expect(expired).toMatchObject({ publicStatus: 'expired', lapsed: true });
    const noEnt = projectPublic(verifiedPrev, computeVerification(base({ entitled: false })), NOW, graceMs);
    expect(noEnt).toMatchObject({ publicStatus: 'not_verified', lapsed: true });
  });
  it('an app never publicly verified gets no grace', () => {
    const p = projectPublic({ ...verifiedPrev, publicStatus: 'not_verified' }, issues, NOW, graceMs);
    expect(p).toMatchObject({ publicStatus: 'not_verified', issuesStarted: false, lapsed: false });
  });
});

describe('indexing + scope label + checks', () => {
  it('only a visible, verified page is indexable', () => {
    expect(isIndexable({ publicStatus: 'verified', public: true })).toBe(true);
    expect(isIndexable({ publicStatus: 'verified', public: false })).toBe(false);
    expect(isIndexable({ publicStatus: 'not_verified', public: true })).toBe(false);
    expect(isIndexable({ publicStatus: 'expired', public: true })).toBe(false);
  });
  it('states which lenses were tested', () => {
    expect(scopeLabel(['outside'])).toBe('From the outside');
    expect(scopeLabel(['outside', 'code'])).toBe('From the outside and code');
    expect(scopeLabel(['outside', 'code', 'database'])).toBe('From the outside, code and database');
    expect(checksFor(['outside']).length).toBeGreaterThan(0);
    expect(checksFor(['outside', 'database']).some((c) => /Row Level Security/.test(c))).toBe(true);
  });
  it('a URL scan alone is enough; a code lens is required once code was scanned', () => {
    const app: RegistryApp = { id: 'a', name: 'Shop', url: 'shop.example.com', githubRepo: 'me/shop', createdAt: iso(NOW) };
    expect(requiredLenses(app, [])).toEqual(['outside']);
    const deep = { id: 'd', status: 'done', type: 'deep', sources: { github: true, githubRepo: 'me/shop', supabase: true } } as unknown as ScanDoc;
    expect(requiredLenses(app, [deep])).toEqual(['outside', 'code', 'database']);
    expect(requiredLenses({ ...app, url: undefined }, [])).toEqual(['code']);
  });
});

describe('slug, ownership parsing, badge', () => {
  it('slug is <name>-<4 chars>, URL-safe', () => {
    expect(makeSlug('My Cool Shop!')).toMatch(/^my-cool-shop-[a-z0-9]{4}$/);
    expect(makeSlug('###')).toMatch(/^app-[a-z0-9]{4}$/);
  });
  it('finds the meta tag in either attribute order, only with the right token', () => {
    expect(hasMetaTag('<head><meta name="veilguard-verification" content="abc123"></head>', 'abc123')).toBe(true);
    expect(hasMetaTag("<meta content='abc123' name='veilguard-verification' />", 'abc123')).toBe(true);
    expect(hasMetaTag('<meta name="veilguard-verification" content="nope">', 'abc123')).toBe(false);
    expect(hasMetaTag('<meta name="description" content="abc123">', 'abc123')).toBe(false);
  });
  it('origin keeps an explicit scheme/port and defaults to https', () => {
    expect(originOf('shop.example.com')).toBe('https://shop.example.com');
    expect(originOf('http://127.0.0.1:4567/x')).toBe('http://127.0.0.1:4567');
  });
  it('badge wording per public status', () => {
    expect(badgeText('verified', '2026-11-15T00:00:00Z')).toBe('Tested Nov 15, 2026');
    expect(badgeText('expired', null)).toBe('Verification expired');
    expect(badgeText('not_verified', null)).toBe('Not currently verified');
    expect(badgeText('unknown', null)).toBe('Not currently verified');
    const svg = renderBadge('verified', '2026-11-15T00:00:00Z');
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg).not.toMatch(/issue/i);
  });
});

describe('config defaults', () => {
  afterEach(() => { delete process.env.VERIFIED_INCLUDED_DAYS; delete process.env.VERIFICATION_GRACE_HOURS; });
  it('included period defaults to 90 days and grace to 72 hours, both overridable', () => {
    expect(config.verifiedIncludedDays).toBe(90);
    expect(config.verificationGraceHours).toBe(72);
    process.env.VERIFIED_INCLUDED_DAYS = '10';
    process.env.VERIFICATION_GRACE_HOURS = '1';
    expect(config.verifiedIncludedDays).toBe(10);
    expect(config.verificationGraceHours).toBe(1);
  });
});
