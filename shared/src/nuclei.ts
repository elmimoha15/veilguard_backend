/**
 * Nuclei (MIT, ProjectDiscovery) with a small hand-picked set of nuclei-templates
 * (MIT): plain GET requests for files and dev tools that should never be public
 * on a live app. Launch Check only (paid, connected, consented), never the free
 * scan.
 *
 * Gentle by construction:
 *  - only the templates listed in worker/nuclei-templates.sha256 are installed
 *    (pinned tag, each file checked by SHA256), and only that folder is passed;
 *  - 5 requests a second, 2 at a time, no retries, a hard time limit;
 *  - no update checks, no interactsh callbacks, no cloud upload, nothing stored;
 *  - our own wording for each template; a result we have no wording for is dropped.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execa } from 'execa';
import type { Finding } from 'veilguard-scanner';

export function nucleiBin(): string {
  return process.env.NUCLEI_BIN || 'nuclei';
}

/** The curated template folder baked into the worker image. Null when not installed. */
export function nucleiTemplatesDir(dir = process.env.NUCLEI_TEMPLATES_DIR): string | null {
  return dir && existsSync(dir) ? dir : null;
}

export function nucleiArgs(url: string, templatesDir: string): string[] {
  return [
    '-u', url,
    '-t', templatesDir,
    '-jsonl', '-silent', '-nc',
    '-duc', // no update checks
    '-ni', // no interactsh (out-of-band) callbacks
    '-or', '-ot', // keep request/response bodies out of the output
    '-rl', '5', '-c', '2', '-bs', '1',
    '-timeout', '10', '-retries', '0', '-mhe', '5',
  ];
}

export interface NucleiHit { templateId: string; matchedAt: string }

/** Run Nuclei over one live URL. Returns null when it could not run. */
export async function runNuclei(url: string, templatesDir: string, timeoutMs = 120_000): Promise<NucleiHit[] | null> {
  // A throwaway HOME: Nuclei writes its config there, and it is deleted after.
  const home = mkdtempSync(join(tmpdir(), 'veilguard-nuclei-'));
  try {
    const r = await execa(nucleiBin(), nucleiArgs(url, templatesDir), {
      timeout: timeoutMs,
      reject: false,
      stdin: 'ignore',
      env: { HOME: home, PATH: process.env.PATH ?? '' },
      extendEnv: false,
    });
    if (r.timedOut || (r.failed && !r.stdout)) return null;
    return parseNucleiJsonl(String(r.stdout));
  } catch {
    return null;
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

export function parseNucleiJsonl(out: string): NucleiHit[] {
  const hits: NucleiHit[] = [];
  for (const line of out.split('\n')) {
    if (!line.trim().startsWith('{')) continue;
    try {
      const d = JSON.parse(line) as { 'template-id'?: string; 'matched-at'?: string };
      if (d['template-id']) hits.push({ templateId: d['template-id'], matchedAt: String(d['matched-at'] ?? '') });
    } catch { /* not a result line */ }
  }
  return hits;
}

interface Wording { severity: Finding['severity']; title: string; why: string; fix: string }

const FILE_FIX = 'Remove this file from the folder your site is served from (or block it in your host settings), and change any key or password it contains.';

/** Our own wording for each template we run (keyed by template id). */
const WORDING: Record<string, Wording> = {
  'npmrc-authtoken': { severity: 'critical', title: 'Your .npmrc file is public and holds an npm token', why: 'Anyone can download this file and use the token inside to publish or read packages as you.', fix: `${FILE_FIX} Revoke the npm token in your npm account.` },
  'aws-credentials': { severity: 'critical', title: 'Your AWS credentials file is public', why: 'Anyone can download your AWS keys from this address and use your cloud account.', fix: `${FILE_FIX} Deactivate these AWS keys right away.` },
  'htpasswd-detection': { severity: 'high', title: 'Your .htpasswd password file is public', why: 'This file holds login names and password hashes. Anyone can download it and try to crack the passwords.', fix: FILE_FIX },
  'docker-compose-config': { severity: 'high', title: 'Your docker-compose file is public', why: 'This file describes your servers and often holds database passwords and keys. Anyone can read it.', fix: FILE_FIX },
  'next-js-config-file': { severity: 'medium', title: 'Your next.config.js file is public', why: 'Your build settings can be downloaded, and they sometimes contain keys or internal addresses.', fix: FILE_FIX },
  'vite-config': { severity: 'medium', title: 'Your vite.config.js file is public', why: 'Your build settings can be downloaded, and they sometimes contain keys or internal addresses.', fix: FILE_FIX },
  'firebase-debug-log': { severity: 'medium', title: 'A Firebase debug log is public', why: 'Debug logs can contain tokens, project details and errors that help an attacker.', fix: FILE_FIX },
  'npm-debug-log': { severity: 'low', title: 'An npm debug log is public', why: 'Debug logs show file paths, versions and sometimes tokens from your build machine.', fix: FILE_FIX },
  'ds-store-file': { severity: 'low', title: 'A .DS_Store file is public', why: 'This macOS file lists the names of files in that folder, which can point an attacker to things you did not mean to publish.', fix: FILE_FIX },
  'backup-directory-listing': { severity: 'medium', title: 'A backup folder on your site lists its files', why: 'Anyone can browse this folder and download any backups in it.', fix: 'Remove the backup folder from your site, or turn off folder listing in your host settings.' },
  'graphql-playground': { severity: 'medium', title: 'A GraphQL playground is open on your live site', why: 'Anyone can explore your API and send queries from this page. It is meant for development only.', fix: 'Turn off the GraphQL playground in production.' },
  'apollo-sandbox-ui-exposed': { severity: 'medium', title: 'The Apollo Sandbox is open on your live site', why: 'Anyone can explore your API and send queries from this page. It is meant for development only.', fix: 'Turn off the Apollo Sandbox and landing page in production.' },
};

export function nucleiFindings(hits: NucleiHit[]): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const h of hits) {
    const w = WORDING[h.templateId];
    if (!w || seen.has(h.templateId)) continue;
    seen.add(h.templateId);
    out.push({
      ruleId: `NUCLEI_${h.templateId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
      category: 'web_config',
      severity: w.severity,
      cwe: 'CWE-538',
      owasp: 'A05:2021',
      title: w.title,
      whyItMatters: w.why,
      evidence: `found at ${h.matchedAt}`.slice(0, 160),
      location: { url: h.matchedAt },
      fix: w.fix,
      fixPrompt: `${w.fix} Change nothing else.`,
      confidence: 'high',
      mode: 'blackbox',
      source: 'nuclei',
    } as Finding);
  }
  return out;
}

/** Template ids we have wording for (the curated set). */
export const NUCLEI_TEMPLATE_IDS = Object.keys(WORDING);

type Runner = (url: string) => Promise<NucleiHit[] | null>;
const defaultRunner: Runner = async (url) => {
  const dir = nucleiTemplatesDir();
  return dir ? runNuclei(url, dir) : []; // not installed (local dev): nothing to run
};
let runner: Runner = defaultRunner;
/** Test seam: stand in for the Nuclei run. Pass null to restore the real one. */
export function setNucleiRunner(fn: Runner | null): void {
  runner = fn ?? defaultRunner;
}

/**
 * The Launch Check's live-site checks. Callers only reach this for a Launch Check
 * run (origin 'launch'); the free scan never does. Returns 'failed' when Nuclei
 * could not run, so the scan can say so instead of looking clean.
 */
export async function launchNucleiFindings(url: string): Promise<Finding[] | 'failed'> {
  const hits = await runner(url);
  return hits === null ? 'failed' : nucleiFindings(hits);
}
