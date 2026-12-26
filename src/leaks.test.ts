// Leaks: noticing one, finding copies, stopping a commit, and not letting it be forgotten. With real git repositories.
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { checkViaAgent, serveAgent, runViaAgent } from './agent.js';
import { main, type CliDeps } from './cli.js';
import { CairnError } from './errors.js';
import { stagedTree } from './git.js';
import { KeyFile } from './identity.js';
import { canConfine } from './sandbox.js';
import { createFinder, scanCommit, tellsApart, unguessable } from './scan.js';
import { allFiles, project, sink, tempDir } from './testkit.js';

const PASS = 'correct horse battery staple';
const KEY = 'sk_live_4eC39HqLyjWZpTT3';
const NEW = 'sk_live_9fD48JrMzkXAqUU4';

const identityArgs = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'init.defaultBranch=main'];
const git = (dir: string, ...args: string[]): string => execFileSync('git', [...identityArgs, ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();

const closing: Array<() => void> = [];
afterEach(() => {
  while (closing.length) closing.pop()!();
});

/** A repository with a store holding API_KEY, committed, driven through the command line. */
async function setup(value = KEY) {
  const manifest = { version: 1, tasks: { loud: { argv: ['node', 'loud.js'], env: ['API_KEY'] }, quiet: { argv: ['node', 'quiet.js'], env: ['API_KEY'] } } };
  const p = project(manifest, {
    'loud.js': "const k = process.env.API_KEY; console.log(k); console.error('again ' + k); console.log(Buffer.from(k).toString('base64'));",
    'quiet.js': "console.log('fine');",
  });
  const typed = { pass: PASS, value };
  let said = '';
  const task = sink();
  const deps: Partial<CliDeps> = {
    cwd: p.dir,
    home: p.trustHome,
    logN: 10,
    presence: { confirm: async () => true },
    input: { read: async (q) => (q.startsWith('Value for') ? typed.value : typed.pass) },
    stdout: task.stream,
    stderr: task.stream,
  };
  /** Exit code, and everything a person would have seen. */
  const run = async (...args: string[]) => {
    said = '';
    const before = task.text().length;
    const code = await main(args, { out: (s) => (said += s), err: (s) => (said += s) }, deps);
    return { code, text: said + task.text().slice(before) };
  };
  git(p.dir, 'init', '-q');
  await run('init', 'alice');
  await run('set', 'API_KEY');
  await run('allow');
  git(p.dir, 'add', '-A');
  git(p.dir, 'commit', '-q', '-m', 'start');
  const write = (name: string, body: string | Buffer) => writeFileSync(join(p.dir, name), body);
  const commit = (message = 'x') => (git(p.dir, 'add', '-A'), git(p.dir, 'commit', '-q', '-m', message));
  const unlock = async () => {
    const identity = new KeyFile(p.trustHome).unlock(PASS);
    const agent = await serveAgent({ identity, home: p.trustHome, ttlMs: 60_000, taskEnv: { PATH: process.env.PATH }, unconfined: !canConfine() });
    closing.push(agent.close);
  };
  return { ...p, run, typed, deps, write, commit, unlock };
}

describe('a task that prints a secret', () => {
  it('is reported when it ends, with how many places, and the value stays hidden', async () => {
    const t = await setup();
    const r = await t.run('run', 'loud');
    expect(r.code).toBe(0);
    expect(r.text).toContain("API_KEY was in this task's output and was hidden (3 places)");
    expect(r.text).not.toContain(KEY);
    expect((await t.run('doctor')).text).toContain('The task "loud" printed API_KEY');
  });

  it('says nothing about a task that does not', async () => {
    const t = await setup();
    expect((await t.run('run', 'quiet')).text).toBe('fine\n');
    expect((await t.run('doctor')).text).not.toContain('printed');
  });

  it('is reported while unlocked too, and recorded for the person', async () => {
    const t = await setup();
    await t.unlock();
    const out = sink();
    await runViaAgent(t.trustHome, t.manifestPath, 'loud', out.stream, out.stream);
    expect(out.text()).toContain('hidden (3 places)');
    expect((await t.run('doctor')).text).toContain('The task "loud" printed API_KEY');
  });
});

describe('cairn scan', () => {
  it('finds nothing in a clean project, and says what it looked at', async () => {
    const t = await setup();
    const r = await t.run('scan');
    expect(r).toMatchObject({ code: 0 });
    expect(r.text).toMatch(/✓ Nothing found: 1 secret looked for in \d+ files and \d+ past versions/);
  });

  it.each([
    ['as it is', KEY],
    ['in base64', Buffer.from(`user:${KEY}`).toString('base64')],
    ['in hex', Buffer.from(KEY).toString('hex')],
    ['backwards', [...KEY].reverse().join('')],
    ['in UTF-16', Buffer.from(`x=${KEY}`, 'utf16le')],
    ['in a binary file', Buffer.concat([Buffer.from([0, 1, 2, 255]), Buffer.from(KEY)])],
  ])('finds a copy %s in a file git ignores', async (_how, body) => {
    const t = await setup();
    t.write('.gitignore', 'notes.txt');
    t.write('notes.txt', body);
    const r = await t.run('scan');
    expect(r.code).toBe(1);
    expect(r.text).toContain('API_KEY  notes.txt');
    expect(r.text).not.toContain(KEY);
  });

  it('finds one deleted long ago, on another branch, in a stash, in a message, and in a commit since replaced', async () => {
    const places: Array<[string, (t: Awaited<ReturnType<typeof setup>>) => void]> = [
      ['old.env', (t) => (t.write('old.env', `K=${KEY}`), t.commit(), rmSync(join(t.dir, 'old.env')), t.commit())],
      ['side.env', (t) => (git(t.dir, 'checkout', '-q', '-b', 'side'), t.write('side.env', KEY), t.commit(), git(t.dir, 'checkout', '-q', 'main'))],
      ['quiet.js', (t) => (t.write('quiet.js', KEY), git(t.dir, 'stash', '-q'))],
      ['a commit message', (t) => void git(t.dir, 'commit', '-q', '--allow-empty', '-m', `use ${KEY}`)],
      ['gone.env', (t) => (t.write('gone.env', KEY), t.commit(), git(t.dir, 'reset', '-q', '--hard', 'HEAD~1'))],
    ];
    for (const [where, leak] of places) {
      const t = await setup();
      leak(t);
      const r = await t.run('scan');
      expect(r.text).toContain(`API_KEY  ${where}`);
      expect(r.text).toContain('In git history here');
      expect(r.text).not.toContain('In plaintext in files');
      expect(r.code).toBe(1);
    }
  });

  it('tells a pushed leak from one that is only here', async () => {
    const t = await setup();
    const remote = tempDir('remote');
    git(remote, 'init', '-q', '--bare');
    git(t.dir, 'remote', 'add', 'origin', remote);
    t.write('a.env', KEY);
    t.commit();
    git(t.dir, 'push', '-q', 'origin', 'main');
    t.write('b.env', `more ${KEY}`);
    t.commit();
    const { text } = await t.run('scan');
    const [pushed = '', local = ''] = text.slice(text.indexOf('on a remote branch')).split('No remote branch');
    expect(pushed).toContain('a.env');
    expect(pushed).not.toContain('b.env');
    expect(local).toContain('b.env');
  });

  it('works from a subfolder and with no git at all', async () => {
    const t = await setup();
    rmSync(join(t.dir, '.git'), { recursive: true, force: true });
    mkdirSync(join(t.dir, 'deep', 'er'), { recursive: true });
    t.write('deep/er/x', KEY);
    const r = await t.run('scan');
    expect(r.text).toContain('API_KEY  deep/er/x:1');
    expect(r.text).toContain('there is no git history here');
  });

  it('does not call a damaged history clean', async () => {
    const t = await setup();
    t.write('a.txt', 'something');
    t.commit();
    const id = git(t.dir, 'rev-parse', 'HEAD:a.txt');
    rmSync(join(t.dir, '.git', 'objects', id.slice(0, 2), id.slice(2)), { force: true });
    const r = await t.run('scan');
    expect(r.code).toBe(2);
    expect(r.text).not.toContain('Nothing found');
    expect(r.text).toContain('could not be read in full');
  });

  it('names values it cannot look for instead of raising false alarms', async () => {
    const t = await setup('production');
    t.write('config.js', 'mode = "production"');
    const r = await t.run('scan');
    expect(r.code).toBe(0);
    expect(r.text).toMatch(/Not looked for.*API_KEY/);
    expect(r.text).not.toContain('Nothing found');
  });

  it('shows a file name with control characters escaped', async () => {
    const t = await setup();
    t.write('a\u001b[2Jb', KEY);
    expect((await t.run('scan')).text).toContain('a\\u001b[2Jb');
  });
});

describe('a leaked value', () => {
  it('is mentioned every time the store is used, until a new value is saved', async () => {
    const t = await setup();
    t.write('.env', `API_KEY=${KEY}`);
    t.commit();
    expect((await t.run('scan')).text).toContain('cairn set API_KEY');
    for (const args of [['list'], ['run', 'quiet']]) expect((await t.run(...args)).text).toContain('Replace API_KEY');
    const doctor = await t.run('doctor');
    expect(doctor.text).toContain('✗ Replace API_KEY');
    expect(doctor.code).toBe(1);

    t.typed.value = NEW;
    expect((await t.run('set', 'API_KEY')).text).not.toContain('Replace');
    for (const args of [['list'], ['run', 'quiet'], ['doctor']]) expect((await t.run(...args)).text).not.toContain('Replace');

    t.typed.value = KEY; // the old one again
    expect((await t.run('set', 'API_KEY')).text).toContain('Replace API_KEY');
  });

  it('is mentioned while unlocked', async () => {
    const t = await setup();
    await t.run('leaked', 'API_KEY');
    await t.unlock();
    const out = sink();
    await runViaAgent(t.trustHome, t.manifestPath, 'quiet', out.stream, out.stream);
    expect(out.text()).toContain('Replace API_KEY');
  });

  it('can be marked and dismissed by a person, and a dismissal outlasts another scan', async () => {
    const t = await setup();
    expect((await t.run('leaked', 'NOPE')).code).toBe(1);
    await t.run('leaked', 'API_KEY');
    expect((await t.run('list')).text).toContain('Replace API_KEY');
    await t.run('leaked', 'API_KEY', '--dismiss');
    expect((await t.run('list')).text).not.toContain('Replace');
    t.write('.env', KEY);
    t.commit();
    expect((await t.run('scan')).text).toContain('You have said these do not need replacing');
    expect((await t.run('list')).text).not.toContain('Replace');
    await t.run('leaked', 'API_KEY');
    expect((await t.run('list')).text).toContain('Replace API_KEY');
  });

  it('is recorded by name only, in a file only its owner can read', async () => {
    const t = await setup();
    t.write('secret.txt', KEY);
    t.commit();
    await t.run('scan');
    await t.run('run', 'loud');
    const finder = createFinder({ API_KEY: KEY });
    for (const bytes of allFiles(t.trustHome)) expect(finder.find(bytes).size).toBe(0);
    expect(readFileSync(join(t.trustHome, 'leaks.json'), 'utf8')).toContain('API_KEY');
  });

  it('is not silently forgotten when the record is damaged', async () => {
    const t = await setup();
    await t.run('leaked', 'API_KEY');
    writeFileSync(join(t.trustHome, 'leaks.json'), '{"x": 1}');
    expect((await t.run('list')).text).toContain('could not be read');
    expect((await t.run('doctor')).text).toContain('could not be read');
  });
});

describe('the check before a commit', () => {
  it('stops a commit with a secret in it, and lets the next one through', async () => {
    const t = await setup();
    t.write('config.js', `one\ntwo\nkey = "${KEY}"`);
    git(t.dir, 'add', '-A');
    const r = await t.run('scan', '--commit');
    expect(r.code).toBe(1);
    expect(r.text).toContain('API_KEY  config.js:3');
    t.write('config.js', 'key = process.env.API_KEY');
    expect((await t.run('scan', '--commit')).code).toBe(1); // still the staged version that counts
    git(t.dir, 'add', '-A');
    expect(await t.run('scan', '--commit')).toEqual({ code: 0, text: '' });
  });

  it('works in the first commit of a repository', async () => {
    const t = await setup();
    rmSync(join(t.dir, '.git'), { recursive: true, force: true });
    git(t.dir, 'init', '-q');
    t.write('a', KEY);
    git(t.dir, 'add', '-A');
    expect((await t.run('scan', '--commit')).text).toContain('API_KEY  a:1');
  });

  it('is refused, not skipped, when locked with nobody there', async () => {
    const t = await setup();
    t.deps.input = { read: async () => { throw new CairnError('no-human', 'no terminal'); } };
    const r = await t.run('scan', '--commit');
    expect(r.code).toBe(1);
    expect(r.text).toContain('Cairn is locked, so this commit was not checked');
  });

  it('needs no passphrase while unlocked', async () => {
    const t = await setup();
    await t.unlock();
    t.typed.pass = 'not asked for';
    t.write('a', KEY);
    git(t.dir, 'add', '-A');
    expect((await t.run('scan', '--commit')).text).toContain('API_KEY  a:1');
  });

  it('does not let a caller of the unlocked process test guesses', async () => {
    for (const weak of ['summer-holidays-2024-at-sea', 'postgres://app:hunter2024x@ep-a1B2c3D4e5F6g7H8.example.com/db', 'ID=a1B2c3D4e5F6g7H8;PW=hunter2024x']) {
      const t = await setup(weak);
      await t.unlock();
      t.write('guesses', weak);
      git(t.dir, 'add', '-A');
      const err = sink();
      expect(await checkViaAgent(t.trustHome, t.dir, stagedTree(t.dir), err.stream)).toEqual({ hits: [], left: 1, large: [] });
      expect((await t.run('scan')).text).toContain('API_KEY  guesses'); // a person with the passphrase is told
    }
  });

  it('is put in place once, and leaves a hook that is already there alone', async () => {
    const t = await setup();
    const hook = join(t.dir, '.git', 'hooks', 'pre-commit');
    expect((await t.run('scan', '--before-commits')).code).toBe(0);
    expect((await t.run('scan', '--before-commits')).text).toContain('already');
    // A stand-in for the installed command, to see how git calls it.
    const bin = tempDir('bin');
    writeFileSync(join(bin, 'cairn'), '#!/bin/sh\necho "$PWD $*" > "$OUT"\nexit "$RESULT"\n');
    chmodSync(join(bin, 'cairn'), 0o755);
    const tryCommit = (result: string) =>
      spawnSync('git', [...identityArgs, 'commit', '--allow-empty', '-m', 'x'], { cwd: t.dir, env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, OUT: join(bin, 'out'), RESULT: result } }).status;
    expect(tryCommit('1')).not.toBe(0);
    expect(readFileSync(join(bin, 'out'), 'utf8')).toMatch(/scan --commit\n$/);
    expect(tryCommit('0')).toBe(0);

    writeFileSync(hook, '#!/bin/sh\nexit 0\n');
    const r = await t.run('scan', '--before-commits');
    expect(r.code).toBe(1);
    expect(r.text).toContain('cairn scan --commit');
    expect(readFileSync(hook, 'utf8')).toBe('#!/bin/sh\nexit 0\n');
    git(t.dir, 'config', 'core.hooksPath', 'elsewhere');
    expect((await t.run('scan', '--before-commits')).code).toBe(1);
    expect(existsSync(join(t.dir, 'elsewhere'))).toBe(false);
  });
});

describe('what is looked for', () => {
  it('leaves out values that are ordinary text', () => {
    for (const s of ['production', 'us-east-1', 'localhost', 'https://api.example.com/v1', 'someone@example.com', 'short1']) expect(tellsApart(s)).toBe(false);
    for (const s of [KEY, 'hunter2024x', 'https://hooks.example.com/services/T0A1/B0C2/a1B2c3D4e5F6g7H8']) expect(tellsApart(s)).toBe(true);
  });

  it('knows random text from words', () => {
    for (const s of [KEY, 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY']) expect(unguessable(s)).toBe(true);
    for (const s of ['correct-horse-battery-staple', 'DB_PASSWORD=hunter2', 'summer-holidays-2024', 'aaaaaaaaaaaaaaaa1']) expect(unguessable(s)).toBe(false);
  });

  it('finds the password inside an address, and the token inside a webhook, on their own', () => {
    const f = createFinder({ DB: 'postgres://app:p%40ss-Word1x@db.example.com/x', HOOK: 'https://hooks.example.com/services/a1B2c3D4e5F6g7H8' });
    expect([...f.find(Buffer.from('x p@ss-Word1x y')).keys()]).toEqual(['DB']);
    expect([...f.find(Buffer.from('id a1B2c3D4e5F6g7H8')).keys()]).toEqual(['HOOK']);
  });

  it('agrees with a plain search, wherever the copy is', () => {
    const secrets = { A: KEY, B: 'hunter2024x', C: 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d' };
    const f = createFinder(secrets);
    for (let pad = 0; pad < 60; pad++) {
      const text = `${'e2x-'.repeat(20).slice(0, pad)}${Object.values(secrets).join('.'.repeat(pad % 5))}${'4'.repeat(pad % 7)}`;
      expect([...f.find(Buffer.from(text))].sort()).toEqual(Object.entries(secrets).map(([n, v]) => [n, text.indexOf(v)]).sort());
    }
    expect(f.find(Buffer.from('')).size).toBe(0);
    expect(createFinder({}).find(Buffer.from('anything')).size).toBe(0);
  });

  it('checks only what a commit changes', async () => {
    const t = await setup();
    t.write('old', KEY);
    t.commit();
    t.write('new', 'fine');
    git(t.dir, 'add', '-A');
    expect(scanCommit(t.dir, stagedTree(t.dir), { API_KEY: KEY }).hits).toEqual([]);
  });
});
