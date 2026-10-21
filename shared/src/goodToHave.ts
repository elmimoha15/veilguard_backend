/**
 * "Good to have" findings: extra hardening (e.g. missing security headers), not
 * holes. They're shown in a collapsed section and kept out of every urgent place:
 * alerts, the free teaser fix, AI fix slots, and the urgent end of fix lists.
 *
 * Scans from before the grouping stored one finding per missing header
 * (WEB_CONFIG_MISSING_*) without the flag; those count too, so a monitoring diff
 * against an old baseline never treats headers as an alertable change.
 */
import { grade as engineGrade, type Finding } from 'veilguard-scanner';

export function isGoodToHave(f: { goodToHave?: boolean; ruleId?: string }): boolean {
  return f.goodToHave === true || /^WEB_CONFIG_MISSING_/.test(f.ruleId ?? '');
}

/** The grade of the real issues only (good-to-have findings left out). */
export function coreGrade(findings: { goodToHave?: boolean; ruleId?: string; severity?: string }[]): string {
  return engineGrade(findings.filter((f) => !isGoodToHave(f)) as Finding[]).grade;
}
