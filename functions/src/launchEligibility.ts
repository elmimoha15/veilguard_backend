import { mkdirSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { execa } from 'execa';
import { buildContext } from 'veilguard-scanner';
import { config } from '../../shared/src/config.js';
import { decryptJson } from '../../shared/src/crypto.js';
import { getConnectionMeta, getEncryptedSecret } from '../../shared/src/firestore.js';
import { installationToken } from '../../shared/src/github-app.js';
import type { GitHubSecret, RegistryApp } from '../../shared/src/types.js';
import type { Backend, IneligibleReason } from '../../shared/src/launch.js';
import { readTexts, firebaseProjectIn, supabaseRefsIn } from '../../shared/src/repo-texts.js';
import { guardPublicTarget } from './target-guard.js';

/**
 * Launch Check eligibility: "can we test this app, and is the connection really
 * this app's?" Runs BEFORE payment, so nobody pays for an app we can't test.
 *
 *  - Supabase app: the connected Supabase project must be the one the live app
 *    talks to (same project ref as the URL its frontend ships).
 *  - Supabase app with no Supabase account to connect (Lovable Cloud): a
 *    connected GitHub repo is the proof; it must point at the same project ref.
 *  - Firebase app: a connected GitHub repo is the proof; its Firebase projectId
 *    must equal the one the live app ships.
 *  - No database seen: a connected GitHub repo makes it a code and live site
 *    check (backend 'code'); there is no database to read.
 *
 * Read-only: one look at the live page (like a free scan) and, for Firebase, a
 * shallow read of the repo in a temp folder that is always deleted.
 */
export interface Eligibility {
  backend: Backend | null;
  eligible: boolean;
  reason: IneligibleReason | null;
  connections: { supabaseRef?: string; githubRepo?: string; supabaseRepoRef?: string };
}

const SUPABASE_REF = /https:\/\/([a-z0-9]{20})\.supabase\.co/i;
/** Read the connected repo's text files without keeping them (temp clone, always deleted). */
export async function peekRepo(uid: string, repo?: string): Promise<{ path: string; text: string }[]> {
  const blob = await getEncryptedSecret(uid, 'github');
  if (!blob) return [];
  let secret: GitHubSecret;
  // A connection saved with another server's key (prod vs local) can't be read: treat it as not connected.
  try { secret = decryptJson<GitHubSecret>(blob); } catch { return []; }
  if (secret.mock) return existsSync(secret.repoPath) ? readTexts(secret.repoPath) : [];
  const dir = join(tmpdir(), 'veilguard-peek', randomBytes(8).toString('hex'));
  mkdirSync(dir, { recursive: true });
  try {
    const token = await installationToken(secret.installationId);
    await execa('git', ['clone', '--depth', '1', `https://x-access-token:${token}@github.com/${repo ?? secret.repo}.git`, dir], { timeout: 120_000 });
    return readTexts(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Look at the live app (public page + bundles) for the backend it talks to. */
async function liveBackend(appUrl: string): Promise<{ supabaseRef?: string; firebaseProject?: string; reachable: boolean }> {
  const url = /^https?:\/\//i.test(appUrl) ? appUrl : `https://${appUrl}`;
  if (!guardPublicTarget({ type: 'url', value: url }, config.allowPrivateTargets).ok) return { reachable: false };
  const ctx = await buildContext({ type: 'url', value: url });
  const d = ctx.discovered ?? {};
  return {
    reachable: !!ctx.http?.reachable,
    supabaseRef: d.supabaseUrl?.match(SUPABASE_REF)?.[1],
    firebaseProject: d.firebaseConfig?.projectId,
  };
}

type LiveResolver = (appUrl: string) => Promise<{ supabaseRef?: string; firebaseProject?: string; reachable: boolean }>;
let resolveLive: LiveResolver = liveBackend;
/** Test seam: stand in for the live page lookup. Pass null to restore the real one. */
export function setLiveBackendResolver(fn: LiveResolver | null): void {
  resolveLive = fn ?? liveBackend;
}

export async function checkEligibility(uid: string, app: RegistryApp): Promise<Eligibility> {
  const no = (reason: IneligibleReason, backend: Backend | null = null): Eligibility => ({ backend, eligible: false, reason, connections: {} });
  if (!app.url) return no('no_backend');
  const live = await resolveLive(app.url);
  if (!live.reachable) return no('unreachable');
  const github = await getConnectionMeta(uid, 'github');
  const repo = app.githubRepo ?? (github?.repo as string | undefined);

  if (live.supabaseRef) {
    const sb = await getConnectionMeta(uid, 'supabase');
    if (sb?.projectRef === live.supabaseRef) {
      return { backend: 'supabase', eligible: true, reason: null, connections: { supabaseRef: live.supabaseRef, ...(github && repo ? { githubRepo: repo } : {}) } };
    }
    // Lovable Cloud fallback: the repo points at the live app's project.
    if (github && repo && supabaseRefsIn(await peekRepo(uid, repo)).has(live.supabaseRef.toLowerCase())) {
      return { backend: 'supabase', eligible: true, reason: null, connections: { githubRepo: repo, supabaseRepoRef: live.supabaseRef.toLowerCase() } };
    }
    return no(sb ? 'project_mismatch' : 'not_connected', 'supabase');
  }
  if (live.firebaseProject) {
    if (!github || !repo) return no('firebase_needs_github', 'firebase');
    const inRepo = firebaseProjectIn(await peekRepo(uid, repo));
    if (inRepo !== live.firebaseProject) return no('project_mismatch', 'firebase');
    return { backend: 'firebase', eligible: true, reason: null, connections: { githubRepo: repo } };
  }
  // No database behind the app: check its code and live site from the connected repo.
  if (github && repo) return { backend: 'code', eligible: true, reason: null, connections: { githubRepo: repo } };
  return no('not_connected', 'code');
}
