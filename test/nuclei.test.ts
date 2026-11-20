/**
 * Nuclei: gentle flags, only our hand-picked templates, our own wording, and a
 * real run against a local server when the binary is installed.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { nucleiArgs, parseNucleiJsonl, nucleiFindings, runNuclei, NUCLEI_TEMPLATE_IDS } from '../shared/src/nuclei.js';

describe('Nuclei, curated and gentle', () => {
  it('runs slowly, with no update checks, no callbacks and no request bodies in the output', () => {
    const a = nucleiArgs('https://app.example.com', '/t').join(' ');
    for (const flag of ['-duc', '-ni', '-or', '-ot', '-rl 5', '-c 2', '-retries 0', '-t /t']) expect(a).toContain(flag);
    expect(a).not.toMatch(/-dast|-fuzz|-code|-headless|-esc|-ut\b|-up\b|-pd\b|-dashboard/);
  });
  it('the template list is exactly the set we have wording for', () => {
    const lines = readFileSync('worker/nuclei-templates.sha256', 'utf8').split('\n').filter((l) => /^[0-9a-f]{64}  http\//.test(l));
    expect(lines).toHaveLength(NUCLEI_TEMPLATE_IDS.length);
    for (const l of lines) expect(l).not.toMatch(/fuzz|dast|intrusive|cve|takeover|default-login|brute/i);
  });
  it('maps known templates to our wording and drops anything else', () => {
    const hits = parseNucleiJsonl([
      JSON.stringify({ 'template-id': 'npmrc-authtoken', 'matched-at': 'https://app.example.com/.npmrc' }),
      JSON.stringify({ 'template-id': 'some-other-template', 'matched-at': 'https://app.example.com/x' }),
      'not json',
    ].join('\n'));
    const out = nucleiFindings(hits);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ ruleId: 'NUCLEI_NPMRC_AUTHTOKEN', severity: 'critical', source: 'nuclei', location: { url: 'https://app.example.com/.npmrc' } });
  });
  it('plain English: no dashes, never claims safe or secure', () => {
    for (const f of nucleiFindings(NUCLEI_TEMPLATE_IDS.map((templateId) => ({ templateId, matchedAt: 'https://a.test/x' })))) {
      for (const t of [f.title, f.whyItMatters, f.fix ?? '', f.fixPrompt ?? '']) {
        expect(t).not.toMatch(/[—–]/);
        expect(t).not.toMatch(/\b(safe|secure)\b/i);
      }
    }
  });

  const real = !!process.env.NUCLEI_BIN && !!process.env.NUCLEI_TEMPLATES_DIR;
  it.skipIf(!real)('real run: finds a public .npmrc on a local server', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'vg-nuclei-site-'));
    writeFileSync(join(dir, '.npmrc'), '//registry.npmjs.org/:_authToken=npm_abcdefghijklmnopqrstuvwxyz0123456789\n');
    const server = createServer((req, res) => {
      if (req.url === '/.npmrc') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end(readFileSync(join(dir, '.npmrc'))); return; }
      res.writeHead(404); res.end('not found');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    try {
      const a = server.address();
      const hits = await runNuclei(`http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`, process.env.NUCLEI_TEMPLATES_DIR!);
      expect(nucleiFindings(hits ?? []).map((f) => f.ruleId)).toEqual(['NUCLEI_NPMRC_AUTHTOKEN']);
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);
});
