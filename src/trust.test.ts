import { chmodSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FileTrustStore } from './trust.js';
import { project } from './testkit.js';

const simple = { version: 1, tasks: { dev: { argv: ['node', 'a.mjs'], env: [] } } };

describe('trust', () => {
  it('trusts only the exact content that was approved', () => {
    const p = project(simple);
    const store = new FileTrustStore(p.trustHome);
    expect(store.isTrusted(p.manifestPath, 'aaa')).toBe(false);
    store.allow(p.manifestPath, 'aaa');
    expect(store.isTrusted(p.manifestPath, 'aaa')).toBe(true);
    expect(store.isTrusted(p.manifestPath, 'bbb')).toBe(false);
  });

  it('forgets on revoke', () => {
    const p = project(simple);
    const store = new FileTrustStore(p.trustHome);
    store.allow(p.manifestPath, 'aaa');
    store.revoke(p.manifestPath);
    expect(store.isTrusted(p.manifestPath, 'aaa')).toBe(false);
  });

  it('keeps the trust file private to its owner', () => {
    const p = project(simple);
    new FileTrustStore(p.trustHome).allow(p.manifestPath, 'aaa');
    const mode = statSync(join(p.trustHome, 'trust.json')).mode & 0o777;
    expect(mode).toBe(0o600);
  });

  it('ignores a trust file other accounts can write', () => {
    const p = project(simple);
    const store = new FileTrustStore(p.trustHome);
    store.allow(p.manifestPath, 'aaa');
    chmodSync(join(p.trustHome, 'trust.json'), 0o666);
    expect(store.isTrusted(p.manifestPath, 'aaa')).toBe(false);
  });

  it('ignores a corrupt trust file', () => {
    const p = project(simple);
    writeFileSync(join(p.trustHome, 'trust.json'), '{nope', { mode: 0o600 });
    expect(new FileTrustStore(p.trustHome).isTrusted(p.manifestPath, 'aaa')).toBe(false);
  });
});
