/**
 * Approve an owner's "not an issue" dismissal after review, so that finding stops
 * blocking the app's verification. An unapproved dismissal still blocks (stops
 * "mark it false positive, get a badge"). Admin credentials only.
 *   GCLOUD_PROJECT=veilguard-d6710 tsx scripts/approve-dismissal.ts <uid> <scanId> <findingId>
 */
import { getDb, getScan, getPublicFinding } from '../shared/src/firestore.js';
import { appKeysOf, fpKey } from '../shared/src/dismissals.js';
import { refreshVerificationsForScan } from '../shared/src/verification.js';

const [uid, scanId, findingId] = process.argv.slice(2);
if (!uid || !scanId || !findingId) {
  console.error('usage: tsx scripts/approve-dismissal.ts <uid> <scanId> <findingId>');
  process.exit(1);
}

const scan = await getScan(scanId);
const finding = await getPublicFinding(scanId, findingId);
if (!scan || scan.ownerUid !== uid || !finding) {
  console.error('scan/finding not found for that user');
  process.exit(1);
}
const key = fpKey(finding);
const at = new Date().toISOString();
const batch = getDb().batch();
for (const k of appKeysOf(scan)) {
  const id = `${uid}__${k.replace(/[/#?[\]]/g, '|')}`;
  batch.set(getDb().collection('appDismissals').doc(id), { uid, appKey: k, keys: { [key]: { ruleId: finding.ruleId, title: finding.title, at, approved: true, approvedAt: at } } }, { merge: true });
}
await batch.commit();
await refreshVerificationsForScan(scanId);
console.log(`approved dismissal of "${finding.title}" (${finding.ruleId}) for ${appKeysOf(scan).join(', ')}`);
process.exit(0);
