import { z } from 'zod';
import { FindingSchema, TargetSchema, CountsSchema, GradeSchema, PassedCheckSchema } from 'veilguard-scanner';
import type { Finding, ScanReport, ScanProgress, Target } from 'veilguard-scanner';

export type { Finding, ScanReport, ScanProgress, Target };
export { FindingSchema };

export type ScanStatus = 'queued' | 'running' | 'done' | 'error';
export type Plan = 'free' | 'guard';
/** Subscription status mirrored from Polar (server-written only). */
export type BillingStatus = 'active' | 'past_due' | 'canceled' | 'expired';

/** Input accepted by POST /createScan. */
export const CreateScanInputSchema = z.object({
  target: TargetSchema,
});
export type CreateScanInput = z.infer<typeof CreateScanInputSchema>;

/** The `users/{uid}` document. Created on first authenticated call. */
export const UserDocSchema = z.object({
  uid: z.string(),
  email: z.string().optional(),
  displayName: z.string().optional(),
  createdAt: z.string(),
  // 'free' by default; only the server (Slice 6 billing / Polar webhook) may change it.
  plan: z.enum(['free', 'guard']),
  // Comp (owner/testing) account: free Guard + effectively-unlimited scans. Set
  // SERVER-ONLY from the COMP_GUARD_EMAILS allowlist (rules-guarded like `plan`).
  comp: z.boolean().optional(),
  provider: z.string().optional(),
  // Reserved for Slice 5 (GitHub/Supabase). Empty for now.
  connections: z.record(z.string(), z.unknown()).default({}),
  alertEmail: z.string().optional(),
  // New users start un-onboarded; the client flips this after onboarding.
  onboarded: z.boolean().default(false),
  // --- Billing (Slice 6) — server-written ONLY (Polar webhook). Additive/optional. ---
  status: z.enum(['active', 'past_due', 'canceled', 'expired']).optional(),
  subscriptionId: z.string().optional(),
  polarCustomerId: z.string().optional(),
  currentPeriodEnd: z.string().optional(), // ISO
  cancelAtPeriodEnd: z.boolean().optional(),
  // Account-wide notification prefs — CLIENT-written (see firestore.rules). Alert
  // prefs are per-app (apps[i].monitoring); these are account-level toggles. The
  // monthly-summary job reads `notifications.summary` (default on when absent).
  notifications: z.object({
    email: z.boolean(),
    critical: z.boolean(),
    deploy: z.boolean(),
    summary: z.boolean(),
  }).partial().optional(),
});
export type UserDoc = z.infer<typeof UserDocSchema>;

/** The `scans/{scanId}` document. Timestamps are ISO strings for portability. */
export const ScanDocSchema = z.object({
  id: z.string(),
  target: TargetSchema,
  // 'url' = black-box free/URL scan (default); 'deep' = white-box connected scan;
  // 'upload' = white-box scan of a folder/zip the user uploaded (Pro-only, one-shot).
  type: z.enum(['url', 'deep', 'upload']).default('url'),
  // For deep scans: which connected sources feed it (+ optional URL). `githubRepo`
  // is the specific owner/name the user chose to scan (validated against their
  // installation); absent → the connection's default repo (back-compat).
  // `upload` marks an uploaded-folder scan (source staged, extracted, then wiped).
  // `firebase` marks a Launch Check run that tests Firestore (rules + code from the repo).
  sources: z.object({ github: z.boolean().optional(), githubRepo: z.string().optional(), supabase: z.boolean().optional(), firebase: z.boolean().optional(), supabaseRepoRef: z.string().regex(/^[a-z0-9]{20}$/).optional(), url: z.string().optional(), upload: z.boolean().optional() }).optional(),
  // null = anonymous free scan (unchanged); a uid = owned by that user.
  ownerUid: z.string().nullable().default(null),
  // Slice 7 (monitoring): 'monitor' = an automatic re-scan (scheduled or push),
  // which the worker diffs against the app's previous scan + may alert on. `appId`
  // ties the scan back to the user's app-registry entry it was triggered for.
  // 'launch' = a Launch Check attack run (first run or "Check my fix").
  origin: z.enum(['user', 'monitor', 'launch']).optional(),
  appId: z.string().optional(),
  status: z.enum(['queued', 'running', 'done', 'error']),
  grade: GradeSchema.optional(),
  score: z.number().int().optional(),
  counts: CountsSchema.optional(),
  // Security checks the app PASSED (positive results) — shown as "what's solid".
  // Never affects the grade; visible to all plans (unlike fixes).
  passed: z.array(PassedCheckSchema).optional(),
  // Informational, client-readable notes about HOW the scan ran (non-secret),
  // e.g. "History too large — scanned current files only". Never affects grade.
  notes: z.array(z.string()).optional(),
  // Free-text failure message (server logs / debugging). Never shown raw to users.
  error: z.string().optional(),
  // Coarse, client-mappable failure reason — the worker classifies each failure so
  // the UI can show a specific, friendly message and retry only transient reasons.
  errorReason: z.enum(['timeout', 'unreachable', 'empty-upload', 'not-found', 'needs-reconnect', 'engine-error']).optional(),
  // Detected tech stack of a deep-scanned repo (client-readable, non-secret) —
  // drives "connect Supabase for a deeper scan" / Firebase-rules-not-in-repo hints.
  stack: z
    .object({ supabase: z.boolean().optional(), firebase: z.boolean().optional(), firebaseRulesInRepo: z.boolean().optional() })
    .optional(),
  // Claude usage for this scan's AI-tailored fixes (deep/upload only) — token
  // counts + an estimated USD cost, surfaced to the user for cost transparency.
  aiUsage: z
    .object({ model: z.string(), calls: z.number().int(), inputTokens: z.number().int(), outputTokens: z.number().int(), estCostUsd: z.number() })
    .optional(),
  // Launch Check runs: how much the stranger-access test covered (for honest report copy).
  launch: z.object({ backend: z.enum(['supabase', 'firebase']), tablesChecked: z.number().int() }).optional(),
  createdAt: z.string(),
  startedAt: z.string().optional(),
  finishedAt: z.string().optional(),
  progress: z
    .object({ done: z.number().int(), total: z.number().int(), phase: z.string() })
    .optional(),
});
export type ScanDoc = z.infer<typeof ScanDocSchema>;
export type ScanErrorReason = NonNullable<ScanDoc['errorReason']>;

/** The job payload carried by the queue. */
export interface ScanJob {
  scanId: string;
}

/* -------------------------------------------------------------------------- */
/* Slice 7 — Monitoring                                                        */
/* -------------------------------------------------------------------------- */

/** How often an app is automatically re-scanned. 'push' = on every git push. */
export type Cadence = 'off' | 'push' | 'daily' | 'weekly' | 'biweekly' | 'monthly';

/** Which new-finding severities are worth an alert. */
export type AlertSeverity = 'critical' | 'high';

/**
 * Per-app monitoring config. Lives (client-owned) on `users/{uid}.apps[i].monitoring`
 * — the client sets it; the scheduler/webhook read it. Run state (last scan, grade,
 * push-debounce) is server-owned and lives in `monitorRuns/{uid}__{appId}`.
 */
export interface AppMonitoring {
  cadence: Cadence;
  /** Email the user when a new alert-worthy finding appears. */
  emailAlerts: boolean;
  /** Lowest severity that triggers an alert (default 'critical'). */
  severity?: AlertSeverity;
}

/** A registry app as stored on the user doc (mirrors the frontend `AppRecord`). */
export interface RegistryApp {
  id: string;
  name: string;
  url?: string;
  githubRepo?: string;
  createdAt: string;
  monitoring?: AppMonitoring;
}

/** A single finding's identity as recorded on a monitoring event (client-readable). */
export interface MonitorFindingRef {
  key: string; // stable finding id
  ruleId: string;
  severity: string;
  title: string;
  where?: string;
}

/** The diff of one monitoring scan vs the app's previous scan. Owner-readable. */
export interface MonitorEvent {
  id: string;
  uid: string;
  appId: string;
  scanId: string;
  prevScanId: string | null;
  newFindings: MonitorFindingRef[];
  resolvedFindings: MonitorFindingRef[];
  gradeBefore: string | null;
  gradeAfter: string | null;
  /** True when this event sent an alert (new critical/high or a grade drop). */
  alerted: boolean;
  createdAt: string;
}

export type Provider = 'github' | 'supabase';

/** Non-secret connection metadata stored (client-readable) under users/{uid}.connections. */
export interface GitHubConnectionMeta {
  // The installation's default repo. ABSENT when the user connected but granted
  // access to no repositories yet (they get connected + guided to push code).
  repo?: string;
  scopes: string[];
  writeAccess: false;
  mock: boolean;
  connectedAt: string;
}
export interface SupabaseConnectionMeta {
  projectRef: string;
  projectName?: string;
  org?: string;
  access: 'read-only';
  scopes?: string[];
  // 'oauth' = connected via Supabase Management API OAuth; 'mock-path' = local fixture.
  mode?: 'oauth' | 'mock-path';
  mock: boolean;
  // Set when a token refresh failed at scan time; the user must reconnect.
  needsReconnect?: boolean;
  connectedAt: string;
}

/** Decrypted credential payloads (only ever in memory server-side). */
export type GitHubSecret = { mock: true; repoPath: string } | { mock: false; installationId: number; repo?: string };
export type SupabaseSecret =
  // Legacy MOCK path (POST /connectSupabase { policiesPath }) — points at a fixture.
  | { mode: 'mock-path'; policiesPath: string }
  // OAuth (real or mock): encrypted access/refresh tokens + which project. In MOCK
  // mode a policiesPath fixture is carried so the scan reads local .sql.
  | { mode: 'oauth'; mock: boolean; accessToken: string; refreshToken?: string; expiresAt?: number; projectRef: string; policiesPath?: string };
