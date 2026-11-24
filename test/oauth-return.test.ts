import { describe, it, expect } from 'vitest';
import { allowedReturn, renderOAuthResult } from '../functions/src/oauth.js';

describe('connect flow returns to where it started', () => {
  it('only trusts the frontend and the local dev app', () => {
    expect(allowedReturn('http://localhost:3000')).toBe('http://localhost:3000');
    expect(allowedReturn('https://evil.example.com')).toBeUndefined();
    expect(allowedReturn('http://localhost:4000')).toBeUndefined();
    expect(allowedReturn(undefined)).toBeUndefined();
  });
  it('sends the browser back to the local app when the flow began there', () => {
    expect(renderOAuthResult('connected=github', 'http://localhost:3000')).toContain('"http://localhost:3000/settings?connected=github"');
    expect(renderOAuthResult('connected=github', 'https://evil.example.com')).not.toContain('evil.example.com');
  });
});
