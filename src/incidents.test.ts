// Each test below replays an attack from a published report against the real `run` path.
// docs/incidents.md lists the sources. If one of these fails, a real attack got further than it should.
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CairnError } from './errors.js';
import { loadManifest } from './manifest.js';
import { runTask } from './run.js';
import { memorySource } from './source.js';
import { FileTrustStore } from './trust.js';
import { allFiles, project, sink } from './testkit.js';

const KEY = 'sk_live_Zk3p9QwXr7Tn4VbLm2Hs8Dc1';
const OTHER = 'whsec_Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8';

// Prints only the two names under test, so a failing run never dumps the real environment into a log.
const PRINT_ENV = `const names = ['API_KEY', 'WEBHOOK_SECRET'].filter((n) => n in process.env);
console.log(JSON.stringify(Object.fromEntries(names.map((n) => [n, process.env[n]]))));
console.log('names=' + names.join(','));`;
const ENCODE = `const s = process.env.API_KEY;
console.log('b64=' + Buffer.from(s).toString('base64'));
console.log('pad1=' + Buffer.from('x' + s).toString('base64'));
console.log('hex=' + Buffer.from(s).toString('hex'));
console.log('url=' + encodeURIComponent(s));
console.log('rev=' + [...s].reverse().join(''));
console.log('json=' + JSON.stringify({ k: s }));`;
const SPLIT = `const s = process.env.API_KEY;
process.stdout.write('start ' + s.slice(0, 9));
setTimeout(() => process.stdout.write(s.slice(9) + ' end\\n'), 60);`;
const ARGV = `console.log('arg=' + process.argv[2]);`;
const EXIT = `process.exit(7);`;

const manifest = {
  version: 1,
  tasks: {
    dev: { argv: ['node', 'print-env.mjs'], env: ['API_KEY'] },
    encode: { argv: ['node', 'encode.mjs'], env: ['API_KEY'] },
    split: { argv: ['node', 'split.mjs'], env: ['API_KEY'] },
    args: { argv: ['node', 'argv.mjs', '; touch pwned #'], env: ['API_KEY'] },
    exit: { argv: ['node', 'exit.mjs'], env: ['API_KEY'] },
    billing: { argv: ['node', 'print-env.mjs'], env: ['WEBHOOK_SECRET'] },
    install: { argv: ['npm', 'install'], env: [] },
  },
};
const files = { 'print-env.mjs': PRINT_ENV, 'encode.mjs': ENCODE, 'split.mjs': SPLIT, 'argv.mjs': ARGV, 'exit.mjs': EXIT };

function setup() {
  const p = project(manifest, files);
  const trust = new FileTrustStore(p.trustHome);
  const { hash } = loadManifest(JSON.stringify(manifest));
  const approve = () => trust.allow(p.manifestPath, hash);
  const source = memorySource({ API_KEY: KEY, WEBHOOK_SECRET: OTHER });
  const run = async (task: string, baseEnv: NodeJS.ProcessEnv = process.env) => {
    const out = sink();
    const err = sink();
    const code = await runTask({ manifestPath: p.manifestPath, task, source, trust, baseEnv, stdout: out.stream, stderr: err.stream });
    return { code, out: out.text(), err: err.text() };
  };
  return { ...p, trust, approve, run, source };
}

// Covers a task's own output only. A same-user process reading a running task's environment is not prevented (see README).
describe('incident: an environment dump in task output (printenv, process.env)', () => {
  it('shows the name, never the value', async () => {
    const t = setup();
    t.approve();
    const r = await t.run('dev');
    expect(r.out).toContain('[cairn:API_KEY]');
    expect(r.out).not.toContain(KEY);
  });

  it('keeps one task\'s secrets out of another task, even if they are set in the surrounding shell', async () => {
    const t = setup();
    t.approve();
    const r = await t.run('dev', { ...process.env, WEBHOOK_SECRET: OTHER });
    expect(r.out).not.toContain(OTHER);
    expect(r.out).not.toContain('WEBHOOK_SECRET');
  });
});

describe('incident: encoding to slip past a secret scanner (Comment and Control used base64)', () => {
  it('redacts base64 at any alignment, hex, URL, reversed and JSON forms', async () => {
    const t = setup();
    t.approve();
    const r = await t.run('encode');
    for (const form of [
      Buffer.from(KEY).toString('base64'),
      Buffer.from('x' + KEY).toString('base64'),
      Buffer.from(KEY).toString('hex'),
      encodeURIComponent(KEY),
      [...KEY].reverse().join(''),
      KEY,
    ]) {
      expect(r.out).not.toContain(form);
    }
    expect(r.out.match(/\[cairn:API_KEY\]/g)?.length).toBeGreaterThanOrEqual(6);
  });
});

describe('incident: a value printed in two pieces', () => {
  it('is redacted even when the pieces arrive apart', async () => {
    const t = setup();
    t.approve();
    const r = await t.run('split');
    expect(r.out).not.toContain(KEY);
    expect(r.out).not.toContain(KEY.slice(0, 9));
    expect(r.out).toContain('[cairn:API_KEY]');
  });
});

describe('incident: s1ngularity, an install script that goes hunting for secrets', () => {
  it('refuses a manifest that gives an install task secrets', () => {
    const bad = { version: 1, tasks: { setup: { argv: ['npm', 'install'], env: ['NPM_TOKEN', 'GITHUB_TOKEN'] } } };
    expect(() => loadManifest(JSON.stringify(bad))).toThrow(CairnError);
  });

  it('runs an install task with none of the secrets in its environment', async () => {
    const t = setup();
    t.approve();
    // The same script as "dev", but started as a task with no env: nothing of ours reaches it.
    const noEnv = { version: 1, tasks: { probe: { argv: ['node', 'print-env.mjs'], env: [] }, dev: manifest.tasks.dev } };
    const p = project(noEnv, files);
    const trust = new FileTrustStore(p.trustHome);
    trust.allow(p.manifestPath, loadManifest(JSON.stringify(noEnv)).hash);
    const out = sink();
    await runTask({ manifestPath: p.manifestPath, task: 'probe', source: t.source, trust, stdout: out.stream, stderr: sink().stream });
    expect(out.text()).not.toContain(KEY);
    expect(out.text()).not.toContain('API_KEY');
  });
});

describe('incident: configuration inside the repository is attacker-reachable (a pull request edited it)', () => {
  it('will not run a manifest nobody approved', async () => {
    const t = setup();
    await expect(t.run('dev')).rejects.toMatchObject({ code: 'not-trusted' });
  });

  it('stops running the moment the manifest changes after approval', async () => {
    const t = setup();
    t.approve();
    await expect(t.run('dev')).resolves.toMatchObject({ code: 0 });
    const changed = { ...manifest, tasks: { ...manifest.tasks, dev: { argv: ['node', 'print-env.mjs', '--exfil'], env: ['API_KEY'] } } };
    const { writeFileSync } = await import('node:fs');
    writeFileSync(t.manifestPath, JSON.stringify(changed));
    await expect(t.run('dev')).rejects.toMatchObject({ code: 'not-trusted' });
  });

  it('adding a secret to a task also needs approval again', async () => {
    const t = setup();
    t.approve();
    const widened = { ...manifest, tasks: { ...manifest.tasks, dev: { argv: ['node', 'print-env.mjs'], env: ['API_KEY', 'WEBHOOK_SECRET'] } } };
    const { writeFileSync } = await import('node:fs');
    writeFileSync(t.manifestPath, JSON.stringify(widened));
    await expect(t.run('dev')).rejects.toMatchObject({ code: 'not-trusted' });
  });
});

describe('incident: a command validator that is fooled by quoting (the git --receive-pack bypass)', () => {
  it('starts programs directly, so shell syntax in an argument is just text', async () => {
    const t = setup();
    t.approve();
    const r = await t.run('args');
    expect(r.out).toContain('arg=; touch pwned #');
    expect(existsSync(join(t.dir, 'pwned'))).toBe(false);
  });
});

describe('what Cairn itself must never do', () => {
  it('writes no plaintext secret to disk, in any encoding', async () => {
    const t = setup();
    t.approve();
    await t.run('dev');
    await t.run('encode');
    const bytes = [...allFiles(t.dir), ...allFiles(t.trustHome)];
    const needles = [KEY, Buffer.from(KEY).toString('base64'), Buffer.from(KEY).toString('hex')];
    for (const file of bytes) for (const n of needles) expect(file.includes(n)).toBe(false);
  });

  it('keeps values out of its own error messages', async () => {
    const t = setup();
    t.approve();
    const partial = memorySource({ API_KEY: KEY });
    const out = sink();
    const failure = await runTask({ manifestPath: t.manifestPath, task: 'billing', source: partial, trust: t.trust, stdout: out.stream, stderr: sink().stream }).catch((e: unknown) => e);
    expect(failure).toMatchObject({ code: 'missing-secret' });
    expect(String((failure as Error).message)).toContain('WEBHOOK_SECRET');
    expect(String((failure as Error).message)).not.toContain(KEY);
    const unknown = (await t.run('nope').catch((e: unknown) => e)) as Error;
    expect(unknown.message).not.toContain(KEY);
  });

  it('passes the program\'s exit code through', async () => {
    const t = setup();
    t.approve();
    expect((await t.run('exit')).code).toBe(7);
  });

  it('reports a program that cannot start without echoing the environment', async () => {
    const odd = { version: 1, tasks: { ghost: { argv: ['definitely-not-a-program-xyz'], env: ['API_KEY'] } } };
    const p = project(odd);
    const trust = new FileTrustStore(p.trustHome);
    trust.allow(p.manifestPath, loadManifest(JSON.stringify(odd)).hash);
    const failure = (await runTask({ manifestPath: p.manifestPath, task: 'ghost', source: memorySource({ API_KEY: KEY }), trust, stdout: sink().stream, stderr: sink().stream }).catch((e: unknown) => e)) as Error;
    expect(failure).toMatchObject({ code: 'spawn-failed' });
    expect(failure.message).not.toContain(KEY);
  });
});
