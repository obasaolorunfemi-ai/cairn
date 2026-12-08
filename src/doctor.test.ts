import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { diagnose } from './doctor.js';
import { project, tempDir } from './testkit.js';

describe('doctor', () => {
  it('finds a plaintext .env, counts it, and never prints a value', () => {
    const p = project({ version: 1, tasks: { dev: { argv: ['node', 'a.mjs'], env: [] } } });
    writeFileSync(join(p.dir, '.env'), 'STRIPE_KEY=sk_live_supersecretvalue\nDATABASE_URL=postgres://u:pw@h/db\n# comment\n');
    writeFileSync(join(p.dir, '.env.example'), 'STRIPE_KEY=\n');
    const findings = diagnose(p.dir, { home: tempDir('home'), trustHome: p.trustHome });
    const text = findings.map((f) => f.message).join('\n');
    expect(text).toContain('.env holds about 2 plaintext variables');
    expect(text).not.toContain('supersecretvalue');
    expect(text).not.toContain('postgres://');
    expect(text).not.toContain('.env.example');
  });

  it('notices a Claude Code deny rule for .env files', () => {
    const p = project({ version: 1, tasks: { dev: { argv: ['node', 'a.mjs'], env: [] } } });
    mkdirSync(join(p.dir, '.claude'));
    writeFileSync(join(p.dir, '.claude', 'settings.json'), JSON.stringify({ permissions: { deny: ['Read(./.env*)'] } }));
    const text = diagnose(p.dir, { home: tempDir('home'), trustHome: p.trustHome }).map((f) => f.message).join('\n');
    expect(text).toContain('deny rule for .env');
  });

  it('says when the manifest is unsafe, and when it has not been approved', () => {
    const bad = project({ version: 1, tasks: { setup: { argv: ['npm', 'install'], env: ['NPM_TOKEN'] } } });
    expect(diagnose(bad.dir, { home: tempDir('home'), trustHome: bad.trustHome }).some((f) => f.level === 'fail')).toBe(true);
    const fine = project({ version: 1, tasks: { dev: { argv: ['node', 'a.mjs'], env: [] } } });
    const f = diagnose(fine.dir, { home: tempDir('home'), trustHome: fine.trustHome });
    expect(f.some((x) => /not approved/.test(x.message))).toBe(true);
  });
});
