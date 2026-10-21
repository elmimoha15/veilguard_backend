/**
 * "Good to have" hardening (grouped security headers) stays out of every urgent
 * place: no monitoring alert (new finding or grade drop), never the free teaser
 * fix while a real issue exists, its own last section in the PDF report.
 * Emulator; deterministic (scans + findings are seeded directly).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { getDb, getScan, getTeaserFindingId } from '../shared/src/firestore.js';
import { recordMonitoringResult } from '../shared/src/monitor.js';
import { isGoodToHave, coreGrade } from '../shared/src/goodToHave.js';
import { buildScanReport } from '../functions/src/scanReport.js';
import { resetSentEmails, getSentEmails } from '../shared/src/email.js';

let n = 0;
const uniq = () => `${Date.now()}-${++n}`;

const HEADERS = {
  ruleId: 'WEB_CONFIG_SECURITY_HEADERS', category: 'web_config', severity: 'low', confidence: 'high', mode: 'blackbox', source: 'native',
  title: 'Your site is missing 6 recommended security headers', whyItMatters: 'Extra hardening.', goodToHave: true,
  location: { url: 'https://gth.example.com' },
};
const HIGH = {
  ruleId: 'WEB_CONFIG_WEAK_COOKIE', category: 'web_config', severity: 'high', confidence: 'high', mode: 'blackbox', source: 'native',
  title: 'A real issue', whyItMatters: 'Real.', location: { url: 'https://gth.example.com' },
};

beforeAll(async () => { await getScan('warmup'); });

async function seedScan(uid: string, appId: string, opts: { grade: string; findings: Record<string, unknown>[]; createdAt: string; origin?: string }) {
  const id = `gth-${uniq()}`;
  const ref = getDb().collection('scans').doc(id);
  await ref.set({
    id, ownerUid: uid, appId, type: 'url', status: 'done', grade: opts.grade, score: 90,
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, passed: 0 },
    target: { type: 'url', value: 'https://gth.example.com' }, createdAt: opts.createdAt, finishedAt: opts.createdAt,
    ...(opts.origin ? { origin: opts.origin } : {}),
  });
  for (const [i, f] of opts.findings.entries()) {
    await ref.collection('findings').doc(`f${i}`).set(f);
    await ref.collection('findings').doc(`f${i}`).collection('private').doc('fix').set({ fix: 'Do the fix.', fixPrompt: 'Prompt.' });
  }
  return id;
}

async function seedUser(uid: string, appId: string) {
  await getDb().collection('users').doc(uid).set({
    plan: 'guard', email: `${uid}@test.dev`,
    apps: [{ id: appId, name: 'GTH app', url: 'https://gth.example.com', monitoring: { cadence: 'daily', emailAlerts: true } }],
  }, { merge: true });
}

describe('isGoodToHave / coreGrade', () => {
  it('flags the grouped finding and the old per-header findings, nothing else', () => {
    expect(isGoodToHave(HEADERS)).toBe(true);
    expect(isGoodToHave({ ruleId: 'WEB_CONFIG_MISSING_CONTENT_SECURITY_POLICY' })).toBe(true);
    expect(isGoodToHave({ ruleId: 'WEB_CONFIG_MISSING_SECURITY_HEADERS' })).toBe(true);
    expect(isGoodToHave(HIGH)).toBe(false);
  });
  it('coreGrade ignores good-to-have findings', () => {
    expect(coreGrade([HEADERS, { ...HEADERS, ruleId: 'WEB_CONFIG_MISSING_X_FRAME_OPTIONS', severity: 'medium', goodToHave: undefined }])).toBe('A');
  });
});

describe('monitoring never alerts on good-to-have', () => {
  it('headers appearing (and the stored grade dropping A→B) records no alert and no new finding', async () => {
    const uid = `gth-u-${uniq()}`; const appId = `app-${uniq()}`;
    await seedUser(uid, appId);
    await seedScan(uid, appId, { grade: 'A', findings: [], createdAt: '2026-10-01T00:00:00.000Z' });
    const cur = await seedScan(uid, appId, { grade: 'B', findings: [HEADERS], createdAt: '2026-10-02T00:00:00.000Z', origin: 'monitor' });
    resetSentEmails();
    const ev = await recordMonitoringResult(cur);
    expect(ev?.alerted).toBe(false);
    expect(ev?.newFindings).toHaveLength(0);
    expect(getSentEmails().length).toBe(0);
  });

  it('control: a real new high still alerts', async () => {
    const uid = `gth-u-${uniq()}`; const appId = `app-${uniq()}`;
    await seedUser(uid, appId);
    await seedScan(uid, appId, { grade: 'A', findings: [HEADERS], createdAt: '2026-10-01T00:00:00.000Z' });
    const cur = await seedScan(uid, appId, { grade: 'B', findings: [HEADERS, HIGH], createdAt: '2026-10-02T00:00:00.000Z', origin: 'monitor' });
    const ev = await recordMonitoringResult(cur);
    expect(ev?.alerted).toBe(true);
    expect(ev?.newFindings.map((f) => f.ruleId)).toEqual(['WEB_CONFIG_WEAK_COOKIE']);
  });
});

describe('teaser fix + PDF report', () => {
  it('the free teaser is a real issue even when it is only low severity', async () => {
    const uid = `gth-u-${uniq()}`;
    const realLow = { ...HIGH, severity: 'low', title: 'Real low' };
    const id = await seedScan(uid, 'app', { grade: 'A', findings: [HEADERS, realLow], createdAt: new Date().toISOString() });
    expect(await getTeaserFindingId(id)).toBe('f1');
  });

  it('good-to-have goes in its own section, apart from the real findings', async () => {
    const uid = `gth-u-${uniq()}`;
    await seedUser(uid, 'app');
    const id = await seedScan(uid, 'app', { grade: 'B', findings: [HEADERS, HIGH], createdAt: new Date().toISOString() });
    const m = await buildScanReport(uid, id, (await getScan(id))!);
    expect(m.findings.map((f) => f.title)).toEqual(['A real issue']);
    expect(m.goodToHave.map((f) => f.title)).toEqual([HEADERS.title]);
  });
});
