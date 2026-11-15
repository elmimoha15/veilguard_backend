import { promises as dns } from 'node:dns';
import { config } from '../../shared/src/config.js';
import { decryptJson } from '../../shared/src/crypto.js';
import { getEncryptedSecret } from '../../shared/src/firestore.js';
import { installationHasRepo } from '../../shared/src/github-app.js';
import type { GitHubSecret } from '../../shared/src/types.js';
import type { OwnershipMethod } from '../../shared/src/verification.js';
import { guardPublicTarget } from './target-guard.js';

/**
 * Ownership proof for "Verified". An app with a URL proves its HOST (it is shown
 * on the public page) by ONE of:
 *   - DNS TXT  `veilguard-verification=<token>` on the host or `_veilguard.<host>`
 *   - `<meta name="veilguard-verification" content="<token>">` on the home page
 *     (the option that works on *.lovable.app style subdomains)
 *   - a `/.well-known/veilguard.txt` file containing the token
 * A repo-only app proves its repo through the connected (read-only) GitHub App.
 *
 * Every HTTP fetch goes through the same SSRF guard as the public scanner, with a
 * short timeout, no redirects and a size cap. Read-only: we never write anything.
 */

export interface OwnershipDeps {
  resolveTxt(host: string): Promise<string[][]>;
  /** Body of a 200 response (capped), or null on any failure. */
  fetchText(url: string): Promise<string | null>;
  githubHasRepo(uid: string, repo: string): Promise<boolean>;
}

const MAX_BYTES = 256 * 1024;

async function defaultFetchText(url: string): Promise<string | null> {
  if (!guardPublicTarget({ type: 'url', value: url }, config.allowPrivateTargets).ok) return null;
  try {
    const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(6000), headers: { 'user-agent': 'veilguard-verification' } });
    if (res.status !== 200 || !res.body) return null;
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      chunks.push(value);
      if (size >= MAX_BYTES) { await reader.cancel(); break; }
    }
    return Buffer.concat(chunks).toString('utf8');
  } catch {
    return null;
  }
}

async function defaultGithubHasRepo(uid: string, repo: string): Promise<boolean> {
  const blob = await getEncryptedSecret(uid, 'github');
  if (!blob) return false;
  const secret = decryptJson<GitHubSecret>(blob);
  if (secret.mock) {
    // MOCK connection: the fixture path's last two segments are its owner/name.
    const name = secret.repoPath.replace(/\/+$/, '').split('/').slice(-2).join('/');
    return name.toLowerCase() === repo.toLowerCase();
  }
  try {
    return await installationHasRepo(secret.installationId, repo);
  } catch {
    return false;
  }
}

const defaults: OwnershipDeps = {
  resolveTxt: (host) => dns.resolveTxt(host),
  fetchText: defaultFetchText,
  githubHasRepo: defaultGithubHasRepo,
};
let deps: OwnershipDeps = defaults;

/** Test seam: replace DNS / HTTP / GitHub lookups. Pass null to restore the real ones. */
export function setOwnershipDeps(d: Partial<OwnershipDeps> | null): void {
  deps = d ? { ...defaults, ...d } : defaults;
}

export const txtValue = (token: string) => `veilguard-verification=${token}`;

/** The meta tag, in either attribute order. Tokens are hex, so no escaping is needed. */
export function hasMetaTag(html: string, token: string): boolean {
  const tags = html.match(/<meta\b[^>]*>/gi) ?? [];
  return tags.some((t) => /name\s*=\s*["']veilguard-verification["']/i.test(t) && new RegExp(`content\\s*=\\s*["']${token}["']`, 'i').test(t));
}

/** `https://host` for a stored app URL (keeps an explicit scheme/port, e.g. local tests). */
export function originOf(appUrl: string): string | null {
  try {
    return new URL(/^https?:\/\//i.test(appUrl) ? appUrl : `https://${appUrl}`).origin;
  } catch {
    return null;
  }
}

export type ProofResult = { ok: true; method: OwnershipMethod } | { ok: false };

/** Look for the host proof: DNS first (cheapest), then the meta tag, then the well-known file. */
export async function checkHostProof(appUrl: string, host: string, token: string): Promise<ProofResult> {
  for (const name of [host, `_veilguard.${host}`]) {
    try {
      const records = await deps.resolveTxt(name);
      if (records.some((r) => r.join('').trim() === txtValue(token))) return { ok: true, method: 'dns' };
    } catch {
      /* NXDOMAIN / no TXT → try the next method */
    }
  }
  const origin = originOf(appUrl);
  if (!origin) return { ok: false };
  const home = await deps.fetchText(`${origin}/`);
  if (home && hasMetaTag(home, token)) return { ok: true, method: 'meta' };
  const file = await deps.fetchText(`${origin}/.well-known/veilguard.txt`);
  if (file && file.includes(token)) return { ok: true, method: 'wellknown' };
  return { ok: false };
}

/** Proof for a repo-only app: the caller's connected GitHub App can see that repo. */
export async function checkRepoProof(uid: string, repo: string): Promise<ProofResult> {
  return (await deps.githubHasRepo(uid, repo)) ? { ok: true, method: 'github' } : { ok: false };
}
