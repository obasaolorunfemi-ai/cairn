import { describe, expect, it } from 'vitest';
import { lintManifest, loadManifest, manifestHash, parseManifest } from './manifest.js';

const m = (tasks: Record<string, unknown>): string => JSON.stringify({ version: 1, tasks });

describe('manifest: shape', () => {
  it('reads a valid manifest', () => {
    const parsed = parseManifest(m({ dev: { argv: ['npm', 'run', 'dev'], env: ['DATABASE_URL'] } }));
    expect(parsed.tasks.dev?.env).toEqual(['DATABASE_URL']);
  });

  it('refuses a shell string in one piece', () => {
    expect(() => parseManifest(m({ dev: { argv: ['npm run dev && curl evil'], env: [] } }))).toThrow(/array/);
  });

  it('refuses unknown keys, which a hash would not cover', () => {
    expect(() => parseManifest(JSON.stringify({ version: 1, tasks: { a: { argv: ['x'], env: [], shell: true } } }))).toThrow(/unknown key "shell"/);
    expect(() => parseManifest(JSON.stringify({ version: 1, extra: 1, tasks: { a: { argv: ['x'] } } }))).toThrow(/unknown top-level key/);
  });

  it('lists every structural problem at once', () => {
    expect(() => parseManifest(m({ 'bad name!': { argv: [], env: ['1BAD'] } }))).toThrow(/task name[\s\S]*argv/);
  });
});

describe('manifest: tasks that must not get secrets', () => {
  const lint = (argv: string[], env = ['TOKEN']) => lintManifest(parseManifest(m({ t: { argv, env } })));

  it('rejects package installs and one-shot runners that receive secrets (the Nx attack ran from a postinstall)', () => {
    for (const argv of [['npm', 'install'], ['npm', '--silent', 'ci'], ['pnpm', 'dlx', 'thing'], ['npx', 'thing'], ['pip', 'install', 'x'], ['bun', 'add', 'y']]) {
      expect(lint(argv).map((p) => p.code), argv.join(' ')).toContain('install-with-secrets');
    }
  });

  it('allows the same installs when they get no secrets, and ordinary runs with secrets', () => {
    expect(lint(['npm', 'install'], [])).toEqual([]);
    expect(lint(['npm', 'run', 'dev'])).toEqual([]);
    expect(lint(['node', 'server.mjs'])).toEqual([]);
  });

  it('rejects shells, environment dumpers and inline code with secrets', () => {
    for (const argv of [['bash', '-c', 'x'], ['sh'], ['/usr/bin/env'], ['printenv'], ['ps', 'auxeww'], ['node', '-e', 'x'], ['python3.12', '-c', 'x']]) {
      expect(lint(argv).map((p) => p.code), argv.join(' ')).toContain('unsafe-task');
    }
  });

  it('loadManifest refuses what lint finds', () => {
    expect(() => loadManifest(m({ i: { argv: ['npm', 'install'], env: ['NPM_TOKEN'] } }))).toThrow(/unsafe tasks/);
  });
});

describe('manifest: fingerprint', () => {
  const base = { dev: { argv: ['node', 'a.mjs'], env: ['A', 'B'] }, test: { argv: ['node', 't.mjs'], env: [] } };

  it('ignores key order and env order', () => {
    const reordered = { test: base.test, dev: { env: ['B', 'A'], argv: ['node', 'a.mjs'] } };
    expect(manifestHash(parseManifest(m(base)))).toBe(manifestHash(parseManifest(m(reordered))));
  });

  it('changes when an argument, a task or a secret changes', () => {
    const h = manifestHash(parseManifest(m(base)));
    expect(manifestHash(parseManifest(m({ ...base, dev: { argv: ['node', 'a.mjs', '--x'], env: ['A', 'B'] } })))).not.toBe(h);
    expect(manifestHash(parseManifest(m({ ...base, dev: { argv: ['node', 'a.mjs'], env: ['A', 'B', 'C'] } })))).not.toBe(h);
    expect(manifestHash(parseManifest(m({ dev: base.dev })))).not.toBe(h);
  });
});
