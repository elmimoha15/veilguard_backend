import { config } from '../../shared/src/config.js';
import { listUserScans } from '../../shared/src/firestore.js';
import { enqueueMonitorScan } from '../../shared/src/monitor.js';
import type { Queue } from '../../shared/src/queue.js';
import { sendOwnershipCheckFailed, sendUpkeepEnding } from '../../shared/src/emails/senders.js';
import {
  findApp,
  isCodeScanOf,
  isOutsideScanOf,
  listVerifications,
  ownershipSubject,
  refreshVerification,
  verificationRef,
  type VerificationDoc,
} from '../../shared/src/verification.js';
import { checkHostProof, checkRepoProof } from './verificationOwnership.js';

export interface SweepResult {
  checked: number;
  ownershipFailed: number;
  ownershipLapsed: number;
  upkeepWarned: number;
  rescans: number;
}

/**
 * Daily Verified sweep (runs from /runSchedules, after monitoring). Per app:
 *  1. re-checks the ownership proof: first failure warns the owner, the
 *     `ownershipMaxFailures`-th consecutive failure drops the ownership (lapse);
 *  2. warns once before the included upkeep period ends on a free account;
 *  3. keeps a verified app on a paid plan fresh with a re-scan every
 *     `verifiedRescanDays`, even if the owner never turned monitoring on;
 *  4. recomputes the status, which applies staleness, upkeep end and the end of
 *     the grace window (and sends the lapse email on the transition).
 */
export async function sweepVerifications(queue: Queue, now = Date.now()): Promise<SweepResult> {
  const out: SweepResult = { checked: 0, ownershipFailed: 0, ownershipLapsed: 0, upkeepWarned: 0, rescans: 0 };
  for (const d of await listVerifications()) {
    try {
      await sweepOne(d, queue, now, out);
    } catch (e) {
      console.error(`[verification-sweep] ${d.uid}/${d.appId} failed:`, e);
    }
  }
  console.log(`[verification-sweep] ${JSON.stringify(out)}`);
  return out;
}

async function sweepOne(d: VerificationDoc, queue: Queue, now: number, out: SweepResult): Promise<void> {
  out.checked++;
  const { user, app } = await findApp(d.uid, d.appId);
  if (!app) {
    await refreshVerification(d.uid, d.appId, now);
    return;
  }
  const to = user?.alertEmail || user?.email;
  const nowIso = new Date(now).toISOString();

  // 1) Ownership re-check.
  if (d.ownership && d.ownership.subject === ownershipSubject(app)) {
    const proof = app.url ? await checkHostProof(app.url, d.ownership.subject, d.ownershipToken) : await checkRepoProof(d.uid, d.ownership.subject);
    if (proof.ok) {
      await verificationRef(d.uid, d.appId).set({ ownership: { ...d.ownership, method: proof.method, lastCheckedAt: nowIso, failures: 0 } }, { merge: true });
    } else {
      const failures = (d.ownership.failures ?? 0) + 1;
      out.ownershipFailed++;
      if (failures >= config.ownershipMaxFailures) {
        out.ownershipLapsed++;
        await verificationRef(d.uid, d.appId).set({ ownership: null, updatedAt: nowIso }, { merge: true });
      } else {
        await verificationRef(d.uid, d.appId).set({ ownership: { ...d.ownership, lastCheckedAt: nowIso, failures } }, { merge: true });
        if (failures === 1 && to) {
          await sendOwnershipCheckFailed({ to, appName: d.appName, subject: d.ownership.subject }).catch((e) => console.error('[verification-sweep] ownership email:', e));
        }
      }
    }
  }

  // 2) Upkeep-ending warning (free accounts only; a paid plan keeps the badge live).
  const paid = !!user && (user.plan !== 'free' || !!user.comp);
  const until = d.entitlement?.includedUntil;
  if (until && !paid && d.upkeepWarnedFor !== until) {
    const left = new Date(until).getTime() - now;
    if (left > 0 && left <= config.verificationWarnDays * 864e5) {
      out.upkeepWarned++;
      await verificationRef(d.uid, d.appId).set({ upkeepWarnedFor: until }, { merge: true });
      if (to) await sendUpkeepEnding({ to, appName: d.appName, includedUntil: until }).catch((e) => console.error('[verification-sweep] upkeep email:', e));
    }
  }

  // 3) Keep entitled apps on a paid plan fresh (re-uses the monitoring enqueue + its gates/caps).
  if (paid && (d.entitlement || user?.comp) && d.ownership) {
    const scans = (await listUserScans(d.uid)).filter((s) => s.status === 'done' && (isOutsideScanOf(s, app) || isCodeScanOf(s, app)));
    const latest = scans[0];
    const age = latest ? now - new Date(latest.finishedAt ?? latest.createdAt).getTime() : Infinity;
    if (age >= config.verifiedRescanDays * 864e5 && (await enqueueMonitorScan(d.uid, app, queue))) out.rescans++;
  }

  // 4) Recompute (staleness, upkeep end, grace window end).
  await refreshVerification(d.uid, d.appId, now);
}
