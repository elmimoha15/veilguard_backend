/**
 * Manual "Verified" grant for by-hand sales (Phase 1). Admin credentials only:
 * run from your machine against the target project, never exposed as an endpoint.
 * The Polar order.paid webhook stays the only AUTOMATED grant path.
 *   GCLOUD_PROJECT=veilguard-d6710 tsx scripts/grant-verified.ts <uid> <appId> [note]
 */
import { findApp, grantEntitlement, getVerification } from '../shared/src/verification.js';

const [uid, appId] = process.argv.slice(2);
if (!uid || !appId) {
  console.error('usage: tsx scripts/grant-verified.ts <uid> <appId>');
  process.exit(1);
}

const { app } = await findApp(uid, appId);
if (!app) {
  console.error(`no app ${appId} on user ${uid}`);
  process.exit(1);
}
const r = await grantEntitlement(uid, app, { source: 'manual' });
const d = await getVerification(uid, appId);
console.log(`grant: ${r} · status=${d?.status} (${d?.reason ?? 'ok'}) · public=${d?.publicStatus} · page=/verified/${d?.slug} · included until ${d?.entitlement?.includedUntil}`);
process.exit(0);
