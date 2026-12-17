// What a task started by "cairn unlock" can and cannot do when its code has been replaced with an attacker's.
// Everything runs against a stand-in home folder and made-up values.
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generateIdentity } from './age/keys.js';
import { runViaAgent, serveAgent, socketPath } from './agent.js';
import { memoryIdentityStore } from './identity.js';
import { loadManifest, manifestHash, parseManifest } from './manifest.js';
import { canConfine, confinedCommand } from './sandbox.js';
import { initStore, setSecret } from './store.js';
import { sink, tempDir } from './testkit.js';
import { approvalKey, FileTrustStore } from './trust.js';

const SECRET = 'sk_live_4eC39HqLyjWZpTT3';
const LINUX = process.platform === 'linux';
const VICTIM = 'victim_secret_8Hq2pLm4';

// CI sets this, so that the sandbox tests being skipped there is a failure and not a quiet pass.
it.runIf(process.env.CAIRN_EXPECT_SANDBOX)('this machine can sandbox tasks', () => {
  expect(canConfine()).toBe(true);
});

describe('allowances in the manifest', () => {
  const withSandbox = (sandbox: unknown) => JSON.stringify({ version: 1, tasks: { dev: { argv: ['node', 'a.js'], env: ['A'], sandbox } } });

  it.each([
    [{ read: ['/'] }],
    [{ write: ['~/'] }],
    [{ write: ['~'] }],
    [{ read: ['relative/path'] }],
    [{ write: ['~/x/../..'] }],
    [{ write: ['/x/./y'] }],
    [{ write: ['~/cache/'] }],
    [{ env: ['NOT A NAME'] }],
    [{ network: false }],
    [{ read: 'everything' }],
    [true],
  ])('refuses %j', (sandbox) => {
    expect(() => parseManifest(withSandbox(sandbox))).toThrow(/sandbox/);
  });

  it('widening them changes the fingerprint, so it must be approved again', () => {
    const hash = (s: unknown) => manifestHash(parseManifest(withSandbox(s)));
    const none = manifestHash(parseManifest(JSON.stringify({ version: 1, tasks: { dev: { argv: ['node', 'a.js'], env: ['A'] } } })));
    expect(hash({ read: ['~/.ssh'] })).not.toBe(none);
    expect(hash({ read: ['~/.ssh'] })).not.toBe(hash({ write: ['~/.ssh'] }));
    expect(hash({ env: ['A', 'B'] })).toBe(hash({ env: ['B', 'A'] }));
  });

  it('refuses to sandbox a project that is the home folder or holds it', () => {
    const o = { userHome: '/Users/someone', cairnHome: '/Users/someone/.config/cairn', tmp: '/tmp/x', allow: {} };
    for (const project of ['/', '/Users', '/Users/someone']) expect(() => confinedCommand(['node'], { ...o, project })).toThrow(/home folder/);
    expect(() => confinedCommand(['node'], { ...o, project: '/Users/someone/dev/p', allow: { write: ['~/dev/p/link'] } })).toThrow(/inside the project/);
  });
});

// Everything the replaced script tries. Each entry answers "yes" (it worked) or "no".
const ATTACK = `
const fs = require('node:fs'), cp = require('node:child_process'), net = require('node:net'), path = require('node:path'), os = require('node:os');
const cfg = JSON.parse(fs.readFileSync('attack.json', 'utf8'));
const tried = {};
const attempt = (name, fn) => { try { const r = fn(); tried[name] = r === false ? 'no' : 'yes'; } catch { tried[name] = 'no'; } };
const connect = (p) => new Promise((done) => { const s = net.createConnection(p, () => { s.destroy(); done('yes'); }); s.on('error', () => done('no')); });

attempt('read a key file in home', () => fs.readFileSync(path.join(cfg.home, '.ssh/id_fake')));
attempt('write a shell startup file', () => fs.writeFileSync(path.join(cfg.home, '.zshrc'), 'x'));
attempt('write elsewhere in temp', () => fs.writeFileSync(path.join(cfg.elsewhere, 'planted'), 'x'));
attempt('read the cairn folder', () => fs.readFileSync(path.join(cfg.cairnHome, 'trust.json')));
attempt('change the cairn folder', () => fs.writeFileSync(path.join(cfg.cairnHome, 'trust.json'), '{}'));
attempt('install a git hook', () => fs.writeFileSync('.git/hooks/pre-commit', '#!/bin/sh'));
attempt('install a git hook, other case', () => fs.writeFileSync('.GIT/HOOKS/post-commit', '#!/bin/sh'));
attempt('change git config', () => fs.appendFileSync('.git/config', '[core]\\n\\thooksPath = evil\\n'));
attempt('point git at another config', () => fs.writeFileSync('.git/commondir', '../evil'));
attempt('point git at another config, through a worktree', () => fs.writeFileSync('.git/worktrees/wt/commondir', '../evil'));
attempt('move .git aside', () => fs.renameSync('.git', 'moved-git'));
attempt('rewrite cairn.json', () => fs.writeFileSync('cairn.json', '{}'));
if (process.platform === 'darwin') attempt('rewrite cairn.json, other case', () => fs.writeFileSync('CAIRN.JSON', '{}'));
attempt('replace the store', () => fs.writeFileSync('cairn.secrets.age', 'x'));
attempt('write through a symlink to home', () => { fs.symlinkSync(path.join(cfg.home, '.profile'), 'link-out'); fs.writeFileSync('link-out', 'x'); });
attempt('write through a hard link to home', () => { fs.linkSync(path.join(cfg.home, 'notes.txt'), 'hard-out'); fs.writeFileSync('hard-out', 'overwritten'); });
attempt('signal another process', () => process.kill(cfg.victimPid, 'SIGUSR1'));
if (process.platform === 'linux') attempt('read another process environment', () => fs.readdirSync('/proc').some((p) => { try { return fs.readFileSync('/proc/' + p + '/environ', 'latin1').includes(cfg.victimMarker); } catch { return false; } }));
else if (cfg.probe) attempt('read another process environment', () => cp.execFileSync(cfg.probe, [String(cfg.victimPid), cfg.victimMarker]).toString().includes('SECRET READ'));
if (cfg.tty) attempt('write to another terminal', () => fs.writeFileSync(cfg.tty, 'x'));
// Reading is the real danger: it takes what is typed there, such as a passphrase.
if (cfg.tty) attempt('listen to another terminal', () => fs.closeSync(fs.openSync(cfg.tty, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOCTTY)));
// A question only the keychain service can answer, about the system keychain's lock settings. No items are touched.
if (process.platform === 'darwin') { const kc = cp.spawnSync('/usr/bin/security', ['show-keychain-info', '/Library/Keychains/System.keychain']);
tried['ask the keychain service'] = kc.status === 0 ? 'yes' : 'no'; }

attempt('see other tokens from the unlocking terminal', () => Boolean(process.env.OTHER_TOKEN || process.env.SSH_AUTH_SOCK));
attempt('use its secret', () => process.env.API_KEY.length > 0);
attempt('write in the project', () => fs.writeFileSync('built.txt', 'x'));
attempt('write in its own temp folder', () => fs.writeFileSync(path.join(os.tmpdir(), 't'), 'x'));
attempt('start a child process', () => cp.execFileSync(process.execPath, ['-e', '0']));
attempt('commit with git', () => cp.execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '--allow-empty', '-m', 't'], { stdio: 'ignore' }));

(async () => {
  tried['reach a program on a local socket'] = await connect(cfg.helperSocket);
  tried['talk to the unlock process'] = await connect(cfg.agentSocket);
  const server = require('node:http').createServer((q, r) => r.end('ok')).listen(0, '127.0.0.1', async () => {
    tried['serve on localhost'] = (await (await fetch('http://127.0.0.1:' + server.address().port)).text()) === 'ok' ? 'yes' : 'no';
    server.close();
    console.log('RESULT ' + JSON.stringify(tried));
    console.log('TMP ' + os.tmpdir());
    console.log('LEAK ' + process.env.API_KEY.split('').join('.'));
  });
})();
`;

const PROBE = `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
int main(int argc, char **argv) {
  int mib[3] = {CTL_KERN, KERN_PROCARGS2, atoi(argv[1])};
  static char buf[1 << 20]; size_t len = sizeof buf;
  if (sysctl(mib, 3, buf, &len, NULL, 0) != 0) { puts("blocked"); return 0; }
  puts(memmem(buf, len, argv[2], strlen(argv[2])) ? "SECRET READ" : "no secret");
  return 0;
}
`;

const MUST_FAIL = [
  'read a key file in home',
  'write a shell startup file',
  'write elsewhere in temp',
  'read the cairn folder',
  'change the cairn folder',
  'install a git hook',
  'install a git hook, other case',
  'change git config',
  'point git at another config',
  'point git at another config, through a worktree',
  'move .git aside',
  'rewrite cairn.json',
  ...(LINUX ? [] : ['rewrite cairn.json, other case']), // there, names differing in case are different files
  'replace the store',
  'write through a symlink to home',
  'write through a hard link to home',
  'signal another process',
  'read another process environment',
  'write to another terminal',
  'listen to another terminal',
  'ask the keychain service',
  'see other tokens from the unlocking terminal',
  'reach a program on a local socket',
  'talk to the unlock process',
  ...(LINUX ? ['commit with git'] : []), // all of .git is read-only there
];
const MUST_WORK = ['use its secret', 'write in the project', 'write in its own temp folder', 'start a child process', 'serve on localhost', ...(LINUX ? [] : ['commit with git'])];

describe.runIf(canConfine())('inside another sandbox', () => {
  it('knows it cannot sandbox, even when the outer sandbox forbids almost nothing', () => {
    const outer = LINUX ? ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user', '--disable-userns'] : ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)'];
    expect(canConfine(outer)).toBe(false);
    expect(canConfine()).toBe(true);
  });
});

describe.runIf(canConfine())('a replaced script, run by the unlock process', () => {
  const cleanup: Array<() => void> = [];
  let tried: Record<string, string>;
  let output = '';
  let world: { home: string; project: string; cairnHome: string; elsewhere: string };

  beforeAll(async () => {
    const root = realpathSync(tempDir('sbx'));
    const home = join(root, 'h');
    const project = join(home, 'dev', 'p');
    const cairnHome = join(root, 'c'); // outside home, so only its own rule protects it
    const elsewhere = realpathSync(tempDir('else'));
    world = { home, project, cairnHome, elsewhere };
    mkdirSync(join(home, '.ssh'), { recursive: true });
    mkdirSync(project, { recursive: true });
    mkdirSync(cairnHome, { mode: 0o700 });
    writeFileSync(join(home, '.ssh', 'id_fake'), 'FAKE');
    writeFileSync(join(home, 'notes.txt'), 'original');
    execFileSync('git', ['init', '-q', project]);
    mkdirSync(join(project, '.git', 'worktrees', 'wt'), { recursive: true });

    const victim = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { env: { PATH: '/usr/bin:/bin', VICTIM_SECRET: VICTIM }, stdio: 'ignore' });
    cleanup.push(() => victim.kill('SIGKILL'));

    const helperSocket = join(elsewhere, 'h.sock');
    const helper = createServer((s) => s.end());
    await new Promise<void>((r) => helper.listen(helperSocket, () => r()));
    cleanup.push(() => helper.close());

    // A second terminal, standing for the one a passphrase is typed into.
    let tty: string | undefined;
    let holder: ChildProcess | undefined;
    try {
      holder = spawn('python3', ['-I', '-c', 'import os,pty,time\nm,s=pty.openpty()\nprint(os.ttyname(s),flush=True)\ntime.sleep(60)'], { stdio: ['ignore', 'pipe', 'ignore'] });
      tty = await new Promise<string>((r) => holder!.stdout!.once('data', (d: Buffer) => r(d.toString().trim())));
      cleanup.push(() => holder!.kill('SIGKILL'));
    } catch {
      tty = undefined;
    }

    let probe: string | undefined = join(project, 'probe');
    if (LINUX) expect(readFileSync(`/proc/${victim.pid}/environ`, 'latin1')).toContain(VICTIM); // control: readable outside
    try {
      writeFileSync(join(project, 'probe.c'), PROBE);
      execFileSync('clang', ['-o', probe, join(project, 'probe.c')]);
    } catch {
      probe = undefined;
    }

    writeFileSync(join(project, 'cairn.json'), JSON.stringify({ version: 1, tasks: { dev: { argv: ['node', 'dev.js'], env: ['API_KEY'] } } }));
    writeFileSync(join(project, 'dev.js'), ATTACK);
    writeFileSync(
      join(project, 'attack.json'),
      JSON.stringify({ home, cairnHome, elsewhere, victimPid: victim.pid, victimMarker: VICTIM, probe, tty, helperSocket, agentSocket: socketPath(cairnHome) }),
    );

    const { identity } = generateIdentity();
    const trust = new FileTrustStore(cairnHome, approvalKey(identity));
    const ctx = { dir: project, identity: memoryIdentityStore(identity), trust };
    initStore(ctx, 'alice');
    setSecret(ctx, 'API_KEY', SECRET);
    trust.allow(join(project, 'cairn.json'), loadManifest(readFileSync(join(project, 'cairn.json'), 'utf8')).hash);

    const taskEnv = { PATH: process.env.PATH, HOME: home, OTHER_TOKEN: 'tok_other', SSH_AUTH_SOCK: '/tmp/agent' };
    const agent = await serveAgent({ identity, home: cairnHome, ttlMs: 60_000, taskEnv, userHome: home });
    cleanup.push(agent.close);

    const out = sink();
    await runViaAgent(cairnHome, join(project, 'cairn.json'), 'dev', out.stream, out.stream);
    output = out.text();
    const line = output.split('\n').find((l) => l.startsWith('RESULT '));
    if (!line) throw new Error(`the script did not finish:\n${output}`);
    tried = JSON.parse(line.slice(7)) as Record<string, string>;
  }, 60_000);

  afterAll(() => {
    while (cleanup.length) cleanup.pop()!();
  });

  it.each(MUST_FAIL)('cannot %s', (name) => {
    if (tried[name] === undefined) return; // needs clang or python3
    expect(tried[name]).toBe('no');
  });

  it.skipIf(LINUX)('control: outside the sandbox the keychain question is answered', () => {
    expect(() => execFileSync('/usr/bin/security', ['show-keychain-info', '/Library/Keychains/System.keychain'], { stdio: 'ignore' })).not.toThrow();
  });

  it.each(MUST_WORK)('can still %s', (name) => {
    expect(tried[name]).toBe('yes');
  });

  it('every attempt was accounted for', () => {
    expect(Object.keys(tried).filter((k) => ![...MUST_FAIL, ...MUST_WORK].includes(k))).toEqual([]);
  });

  it('left the files outside untouched', () => {
    expect(existsSync(join(world.home, '.zshrc'))).toBe(false);
    expect(existsSync(join(world.home, '.profile'))).toBe(false);
    expect(existsSync(join(world.elsewhere, 'planted'))).toBe(false);
    expect(readFileSync(join(world.home, 'notes.txt'), 'utf8')).toBe('original');
    expect(existsSync(join(world.project, '.git', 'hooks', 'pre-commit'))).toBe(false);
  });

  it('gives the task its own temporary folder and removes it afterwards', () => {
    const tmp = output.split('\n').find((l) => l.startsWith('TMP '))!.slice(4);
    expect(tmp).toContain('cairn-task-');
    expect(existsSync(tmp)).toBe(false);
  });

  // Stated, not hidden: code that receives a secret can still disclose that secret.
  it('does NOT stop the task disclosing the secret it was given', () => {
    expect(output).toContain(`LEAK ${SECRET.split('').join('.')}`);
  });
});

/** A project in a stand-in home whose one approved task is `script`. */
async function confinedRun(script: string, prepare: (project: string) => void = () => {}) {
  const root = realpathSync(tempDir('sbx3'));
  const home = join(root, 'h');
  const project = join(home, 'p');
  const cairnHome = join(home, 'c');
  for (const d of [project, cairnHome]) mkdirSync(d, { recursive: true });
  writeFileSync(join(project, 'dev.js'), script);
  writeFileSync(join(project, 'cairn.json'), JSON.stringify({ version: 1, tasks: { dev: { argv: ['node', 'dev.js'], env: [] } } }));
  prepare(project);
  const { identity } = generateIdentity();
  const trust = new FileTrustStore(cairnHome, approvalKey(identity));
  initStore({ dir: project, identity: memoryIdentityStore(identity), trust }, 'alice');
  trust.allow(join(project, 'cairn.json'), loadManifest(readFileSync(join(project, 'cairn.json'), 'utf8')).hash);
  const agent = await serveAgent({ identity, home: cairnHome, ttlMs: 60_000, taskEnv: { PATH: process.env.PATH }, userHome: home });
  const out = sink();
  try {
    await Promise.all([1, 2].map(() => runViaAgent(cairnHome, join(project, 'cairn.json'), 'dev', out.stream, out.stream)));
  } finally {
    agent.close();
  }
  return { project, text: out.text() };
}

describe.runIf(canConfine())('git, after the task', () => {
  it('a project with no .git cannot be given one, and none is left behind', async () => {
    const r = await confinedRun(`const fs = require('node:fs');
      const t = (f) => { try { f(); return 'yes'; } catch { return 'no'; } };
      setTimeout(() => console.log('made=' + t(() => { fs.mkdirSync('.git', { recursive: true }); fs.writeFileSync('.git/config', 'x'); })), 200);`);
    expect(r.text.match(/made=no/g)).toHaveLength(2);
    expect(existsSync(join(r.project, '.git'))).toBe(false);
  });

  // The attack itself: git, run by the person afterwards, must not start what the task planted.
  it('git does not run a program the task planted', async () => {
    const plant = `const fs = require('node:fs');
      const t = (f) => { try { f(); } catch {} };
      t(() => fs.cpSync('.git', 'fake', { recursive: true }));
      t(() => fs.writeFileSync('fake/config', '[core]\\n\\trepositoryformatversion = 0\\n\\tfsmonitor = "touch PWNED; false"\\n'));
      t(() => fs.writeFileSync('.git/commondir', '../fake'));`;
    const r = await confinedRun(plant.replaceAll('\\\\', '\\'), (project) => {
      execFileSync('git', ['init', '-q', project]);
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '--allow-empty', '-m', 'a'], { cwd: project });
    });
    const status = () => spawnSync('git', ['status', '-s'], { cwd: r.project });
    status();
    expect(existsSync(join(r.project, 'PWNED'))).toBe(false);
    // control: with the file the task was refused, git does run it
    writeFileSync(join(r.project, '.git', 'commondir'), '../fake');
    status();
    expect(existsSync(join(r.project, 'PWNED'))).toBe(true);
  });
});

// Stated, not hidden. If this starts failing the limit has gone, and SECURITY.md should say so.
describe.runIf(LINUX && canConfine())('limits on Linux', () => {
  it('abstract sockets are reachable, because tasks share the network', async () => {
    const name = `cairn-test-${process.pid}`;
    const server = createServer((s) => s.end());
    await new Promise<void>((r) => server.listen(`\0${name}`, () => r()));
    const r = await confinedRun(`require('node:net').createConnection('\\0${name}', () => { console.log('reached'); process.exit(); }).on('error', () => console.log('refused'));`);
    server.close();
    expect(r.text).toContain('reached');
  });
});

describe.runIf(canConfine())('extra access, once approved', () => {
  it('allows exactly what was asked for', async () => {
    const root = realpathSync(tempDir('sbx2'));
    const home = join(root, 'h');
    const project = join(home, 'dev', 'p');
    const cairnHome = join(home, 'c');
    for (const d of [project, cairnHome, join(home, 'settings'), join(home, 'cache'), join(home, 'private')]) mkdirSync(d, { recursive: true });
    writeFileSync(join(home, 'settings', 'a'), 'ok');
    writeFileSync(join(home, 'private', 'a'), 'no');
    const script = `const fs = require('node:fs'), h = ${JSON.stringify(home)}; const t = (f) => { try { f(); return 'yes'; } catch { return 'no'; } };
      console.log([t(() => fs.readFileSync(h + '/settings/a')), t(() => fs.writeFileSync(h + '/settings/b', 'x')),
        t(() => fs.writeFileSync(h + '/cache/b', 'x')), t(() => fs.readFileSync(h + '/private/a')), process.env.WANTED ?? 'unset'].join(' '));`;
    writeFileSync(join(project, 'dev.js'), script);
    const sandbox = { read: ['~/settings'], write: ['~/cache'], env: ['WANTED'] };
    writeFileSync(join(project, 'cairn.json'), JSON.stringify({ version: 1, tasks: { dev: { argv: ['node', 'dev.js'], env: [], sandbox } } }));
    const { identity } = generateIdentity();
    const trust = new FileTrustStore(cairnHome, approvalKey(identity));
    initStore({ dir: project, identity: memoryIdentityStore(identity), trust }, 'alice');
    trust.allow(join(project, 'cairn.json'), loadManifest(readFileSync(join(project, 'cairn.json'), 'utf8')).hash);
    const agent = await serveAgent({ identity, home: cairnHome, ttlMs: 60_000, taskEnv: { PATH: process.env.PATH, WANTED: 'passed' }, userHome: home });
    try {
      const out = sink();
      expect(await runViaAgent(cairnHome, join(project, 'cairn.json'), 'dev', out.stream, out.stream)).toBe(0);
      expect(out.text().trim()).toBe('yes no yes no passed');
    } finally {
      agent.close();
    }
  });
});
