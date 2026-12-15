/**
 * Runs the README "Usage" snippets as written, in order, against the library.
 * Import lines are dropped; every other line executes.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as lib from '../src/index.js';

function usageCode(): string {
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const usage = md.slice(md.indexOf('## Usage'), md.indexOf('## API'));
  const blocks = [...usage.matchAll(/```ts\n([\s\S]*?)```/g)].map((m) => m[1]);
  return blocks.join('\n').replace(/import\s*\{[^}]*\}\s*from\s*'nostr-companion-pairing';/g, '');
}

describe('README', () => {
  it('usage snippets run end to end', async () => {
    const code = usageCode();
    expect(code).toContain('createPairingOffer');
    const names = Object.keys(lib).join(', ');
    const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
    const run = new AsyncFunction('lib', `const { ${names} } = lib;\n{\n${code}\nreturn { paired, result, active, anchor, blocked, recoveryCode };\n}`);
    const out = await run(lib);
    expect(lib.verifyPairedState(out.paired)).toBe(out.paired);
    expect(out.result.decision).toBe('approve');
    expect(out.active.record.epoch).toBe(1);
    expect(out.anchor.status).toBe('active');
    expect(out.blocked.ok === false && out.blocked.code === 'UNAUTHORISED_TRANSITION').toBe(true);
    expect(out.recoveryCode).toMatch(/^[0-9A-Z]{5}(-[0-9A-Z]{5}){5}$/);
  });
});
