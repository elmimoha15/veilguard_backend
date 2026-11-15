/**
 * Grant a Launch Check by hand (a sale made outside Polar). Admin credentials
 * only: run from your machine against the target project; never an endpoint.
 * The Polar order.paid webhook stays the only AUTOMATED way to grant one.
 *   GCLOUD_PROJECT=veilguard-d6710 tsx scripts/launch-grant.ts <uid> <appId>
 */
import { findApp, grantLaunch, getLaunch } from '../shared/src/launch.js';

const [uid, appId] = process.argv.slice(2);
if (!uid || !appId) {
  console.error('usage: tsx scripts/launch-grant.ts <uid> <appId>');
  process.exit(1);
}
const app = await findApp(uid, appId);
if (!app) {
  console.error(`no app ${appId} on user ${uid}`);
  process.exit(1);
}
const r = await grantLaunch(uid, app, { source: 'manual' });
const l = await getLaunch(uid, appId);
console.log(`grant: ${r} · eligible=${l?.eligible} · consent=${l?.consentId ? 'yes' : 'no'} · checks until ${l?.entitlement?.recheckUntil}`);
process.exit(0);
