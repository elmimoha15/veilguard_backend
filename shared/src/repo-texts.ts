import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Bounded read of a code folder's text files (an ephemeral clone or workspace),
 * used by Launch Check to find Firebase config, Firestore rules and collection
 * names. Nothing read here is stored; callers delete the folder afterwards.
 */
const FIREBASE_PROJECT = /["']?projectId["']?\s*[:=]\s*["']([a-z0-9][a-z0-9-]{4,29})["']/;
const TEXT_EXT = /\.(js|jsx|ts|tsx|mjs|cjs|json|env|html|vue|svelte|rules)$/i;
const SKIP_DIR = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage']);

/** Text files of a folder, bounded (count + size) so a huge repo can't stall the check. */
export function readTexts(root: string, max = 400): { path: string; text: string }[] {
  const out: { path: string; text: string }[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      if (out.length >= max) return;
      const p = join(dir, name);
      const st = statSync(p);
      if (st.isDirectory()) { if (!SKIP_DIR.has(name)) walk(p); continue; }
      if ((TEXT_EXT.test(name) || name === 'firestore.rules') && st.size < 400_000) out.push({ path: p.slice(root.length + 1), text: readFileSync(p, 'utf8') });
    }
  };
  walk(root);
  return out;
}


/** Public Firebase web config in the repo: { projectId, apiKey } (both public by design). */
export function firebaseConfigIn(texts: { text: string }[]): { projectId?: string; apiKey?: string } {
  for (const t of texts) {
    const p = t.text.match(FIREBASE_PROJECT);
    const k = t.text.match(/["']?apiKey["']?\s*[:=]\s*["'](AIza[0-9A-Za-z_-]{35})["']/);
    if (p && k) return { projectId: p[1], apiKey: k[1] };
  }
  return {};
}

/** Supabase project refs the repo points at (https://<ref>.supabase.co). */
export function supabaseRefsIn(texts: { text: string }[]): Set<string> {
  const refs = new Set<string>();
  for (const t of texts) for (const m of t.text.matchAll(/https:\/\/([a-z0-9]{20})\.supabase\.co/gi)) refs.add(m[1]!.toLowerCase());
  return refs;
}

/**
 * The PUBLIC Supabase key the repo ships for this project: a publishable key, or
 * a legacy JWT whose role is anon. A service role key is never returned.
 */
export function supabaseAnonKeyIn(texts: { text: string }[], ref: string): string | null {
  for (const t of texts) {
    if (!t.text.includes(ref)) continue;
    const pub = t.text.match(/\bsb_publishable_[A-Za-z0-9_-]{20,}/);
    if (pub) return pub[0];
    for (const m of t.text.matchAll(/\beyJ[A-Za-z0-9_-]+\.(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+/g)) {
      try {
        const claims = JSON.parse(Buffer.from(m[1]!, 'base64url').toString('utf8')) as { role?: string; ref?: string };
        if (claims.role === 'anon' && (!claims.ref || claims.ref === ref)) return m[0];
      } catch { /* not a JWT */ }
    }
  }
  return null;
}

export function firebaseProjectIn(texts: { text: string }[]): string | null {
  for (const t of texts) {
    const m = t.text.match(FIREBASE_PROJECT);
    if (m && /apiKey|firebase/i.test(t.text)) return m[1]!;
  }
  return null;
}

