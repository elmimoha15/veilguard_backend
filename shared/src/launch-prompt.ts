/**
 * Launch Check copy that the customer sees or pastes: proof sentences, the ONE
 * fix prompt for their AI tool, short follow-ups for anything not fixed yet, and
 * the "only you can do this" steps (like replacing a leaked key).
 *
 * Copy rules: plain English, calm, no dashes, no jargon, never "secure"/"safe".
 * The prompt always tells the AI to change nothing else and keep every feature
 * working. The deterministic version below is always available; Claude may tidy
 * the wording on a first run, and its output is only used if it keeps the rules.
 */
import { rewriteLaunchPrompt } from './claude-fix.js';
import type { AttackData } from './launch.js';

export type PromptItem =
  | { key: string; kind: 'table'; title: string; table: string; backend: 'supabase' | 'firebase'; tableKind: 'table' | 'collection' }
  | { key: string; kind: 'code'; title: string; ruleId: string; where?: string; whyItMatters?: string; fix?: string };

/** Onboarding "built with" labels (and slugs) → how we name the tool. */
const TOOLS: Record<string, string> = {
  lovable: 'Lovable',
  bolt: 'Bolt',
  cursor: 'Cursor',
  replit: 'Replit',
  v0: 'v0',
  'claude-code': 'Claude Code',
  windsurf: 'Windsurf',
};
export const TOOL_KEYS = Object.keys(TOOLS);

export function toolKey(label: string | undefined | null): string | null {
  if (!label) return null;
  const k = label.trim().toLowerCase().replace(/\s+/g, '-');
  return TOOLS[k] ? k : null;
}
export const toolName = (key: string | null) => (key && TOOLS[key]) || 'your AI coding tool';
/** Tools that edit code in a local project (vs. hosted builders that apply migrations for you). */
const EDITOR_TOOLS = new Set(['cursor', 'claude-code', 'windsurf']);

const fmt = (n: number) => n.toLocaleString('en-US');

/** "A stranger could read 1,240 records from your orders table." Counts only, never contents. */
export function proofSentence(a: AttackData): string {
  const what = a.kind === 'collection' ? 'collection' : 'table';
  const n = a.count ?? 0;
  if (n > 0) {
    const about = a.countKind === 'estimated' ? 'about ' : '';
    return `A stranger could read ${about}${fmt(n)} ${n === 1 ? 'record' : 'records'} from your ${a.name} ${what}.`;
  }
  if (a.count === 0) return `Your ${a.name} ${what} is open to strangers. It is empty now, but anything saved here will be readable.`;
  return `Your ${a.name} ${what} is open to strangers. Anything saved here can be read by anyone.`;
}

/** What to ask the AI for one problem. */
function instruction(item: PromptItem, tool: string): string {
  if (item.kind === 'table') {
    if (item.backend === 'firebase') {
      return `The "${item.table}" Firestore collection can be read by anyone who is not signed in. In firestore.rules, only let signed in users read it, and only their own documents (compare request.auth.uid with the document's owner field). Remove any rule that allows reading without signing in, including date based "test mode" rules.`;
    }
    const migrate = EDITOR_TOOLS.has(tool) ? ' Make the change in a new SQL migration file.' : ' Make the change as a database migration so it is applied to my Supabase project.';
    return `The "${item.table}" table in Supabase can be read by anyone, even people who are not signed in. Turn on Row Level Security for it and add policies so a signed in user can only read and change their own rows (match the row's owner column to auth.uid()). Do not give the anon role any access to it.${migrate}`;
  }
  const where = item.where ? ` It is in ${item.where}.` : '';
  if (isSecretRule(item.ruleId)) {
    return `${item.title}.${where} Remove this key from any code that runs in the browser or is saved in the project. Move the code that needs it into a server side function that reads the key from a server secret. Do not write any key into the code; I will add the new key myself.`;
  }
  const why = item.whyItMatters ? ` ${item.whyItMatters.replace(/[—–]/g, ',')}` : '';
  // The finding's own fix when it has one (written in our words per check), else a general ask.
  const fix = item.fix?.trim() ? ` ${item.fix.trim().replace(/\s*[—–]\s*/g, ', ')}` : ' Fix the cause with the smallest change possible.';
  return `${item.title}.${where}${why}${fix}`;
}

const isSecretRule = (ruleId: string) => /^SECRETS_|PUBLIC_SECRET|COMMITTED_ENV|SERVICE_ROLE/i.test(ruleId);

/** The deterministic prompt: always available, always follows the rules. */
export function draftLaunchPrompt(items: PromptItem[], tool: string): string {
  const lines = [
    'I am getting my app ready to launch. A security test found the problems below. Please fix them in this order.',
    '',
    'Rules for this change:',
    '1. Only change what is needed to fix these problems. Change nothing else.',
    '2. Keep every existing feature, page and design working exactly as it does now.',
    '3. Never put a secret key in code that runs in the browser.',
    '4. When you are done, tell me in plain words what you changed.',
    '',
    'Problems to fix:',
    ...items.map((it, i) => `${i + 1}. ${instruction(it, tool)}`),
  ];
  if (items.some((it) => it.kind === 'code' && isSecretRule(it.ruleId))) {
    lines.push('', 'Some keys must be replaced by hand. I will do that myself, so do not create, invent or paste any keys.');
  }
  return lines.join('\n');
}

/** The one prompt. Claude may tidy it on a first run; otherwise (or if it breaks a rule) the draft is used. */
export async function composeLaunchPrompt(items: PromptItem[], tool: string, opts: { useAi?: boolean } = {}): Promise<string> {
  const draft = draftLaunchPrompt(items, tool);
  if (!opts.useAi) return draft;
  try {
    const better = await rewriteLaunchPrompt(draft, toolName(tool));
    if (better && keepsTheRules(better, items)) return better;
  } catch (e) {
    console.error('[launch] prompt rewrite failed, using the draft:', e instanceof Error ? e.message : e);
  }
  return draft;
}

/** A rewrite is only accepted if it keeps the guard rails and still names every table. */
export function keepsTheRules(text: string, items: PromptItem[]): boolean {
  if (!/change nothing else/i.test(text) || !/keep every existing feature/i.test(text)) return false;
  if (/[—–]/.test(text)) return false;
  return items.every((it) => it.kind !== 'table' || text.includes(it.table));
}

/** Short prompt for a problem that a recheck found is still there. */
export function followUpPrompt(item: PromptItem, tool: string): string {
  return `My last change did not fix this yet. ${instruction(item, tool)} Change nothing else and keep every existing feature working.`;
}

/** "Only you can do this" steps, e.g. replacing a leaked key. Numbered, plain English. */
export function manualStepsFor(items: PromptItem[]): { key: string; title: string; steps: string[] }[] {
  const out: { key: string; title: string; steps: string[] }[] = [];
  for (const it of items) {
    if (it.kind !== 'code' || !isSecretRule(it.ruleId)) continue;
    const provider = providerOf(it.ruleId, it.title);
    out.push({
      key: it.key,
      title: `Replace the leaked ${provider.name} key`,
      steps: [
        `Open ${provider.where} and create a new key.`,
        'Delete or roll the old key so the leaked one stops working.',
        'Add the new key to your app as a server secret (for example in Supabase Edge Function secrets, or your host\'s environment settings). Never paste it into the chat or the code.',
        'Publish your app, then press Check my fix.',
      ],
    });
  }
  return out;
}

function providerOf(ruleId: string, title: string): { name: string; where: string } {
  const s = `${ruleId} ${title}`.toLowerCase();
  if (s.includes('stripe')) return { name: 'Stripe', where: 'your Stripe dashboard (Developers, then API keys)' };
  if (s.includes('service_role') || s.includes('service role') || s.includes('supabase')) return { name: 'Supabase', where: 'your Supabase project settings (API keys)' };
  if (s.includes('openai')) return { name: 'OpenAI', where: 'the OpenAI platform (API keys)' };
  if (s.includes('anthropic')) return { name: 'Anthropic', where: 'the Anthropic console (API keys)' };
  if (s.includes('resend')) return { name: 'Resend', where: 'your Resend dashboard (API keys)' };
  if (s.includes('github')) return { name: 'GitHub', where: 'your GitHub settings (Developer settings, tokens)' };
  if (s.includes('aws')) return { name: 'AWS', where: 'the AWS console (IAM, access keys)' };
  if (s.includes('firebase') || s.includes('google')) return { name: 'Google', where: 'the Google Cloud console (Credentials)' };
  return { name: 'secret', where: 'the service that issued this key' };
}
