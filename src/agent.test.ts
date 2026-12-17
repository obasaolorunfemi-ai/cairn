import { existsSync, readdirSync, readFileSync, readlinkSync, realpathSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateIdentity } from './age/keys.js';
import { agentStatus, lockAgent, runViaAgent, serveAgent, socketPath, startAgent } from './agent.js';
import { memoryIdentityStore } from './identity.js';
import { loadManifest } from './manifest.js';
import { runTask } from './run.js';
import { canConfine } from './sandbox.js';
import { initStore, setSecret, storeSource } from './store.js';
import { project, sink, tempDir } from './testkit.js';
import { approvalKey, FileTrustStore } from './trust.js';

const SECRET = 'sk_live_4eC39HqLyjWZpTT3';
/** Elsewhere there is no sandbox to test; the rest of the behaviour is the same. */
const CONFINED = canConfine();

const SCRIPTS = {
  'show.js': "process.stdout.write('dir=' + process.cwd().split('/').pop() + ' key=' + process.env.API_KEY + ' len=' + process.env.API_KEY.length + ' extra=' + (process.env.INJECTED ?? 'none') + '\\n'); process.exitCode = 3;",
  // Starts a child of its own, then waits. Both write their process ids.
  'serve.js': "const { spawn } = require('node:child_process'); const c = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { stdio: 'ignore' }); require('node:fs').writeFileSync('pids', process.pid + ' ' + c.pid); setInterval(()=>{},1000);",
};

const MANIFEST = { version: 1, tasks: { show: { argv: ['node', 'show.js'], env: ['API_KEY'] }, serve: { argv: ['node', 'serve.js'], env: ['API_KEY'] } } };

const agents: Array<() => void> = [];
afterEach(() => {
  while (agents.length) agents.pop()!();
});

/** A project with a store and an approved manifest, and the keys to it. */
function setup() {
  const p = project(MANIFEST, SCRIPTS);
  const { identity } = generateIdentity();
  const trust = new FileTrustStore(p.trustHome, approvalKey(identity));
  const ctx = { dir: p.dir, identity: memoryIdentityStore(identity), trust };
  initStore(ctx, 'alice');
  setSecret(ctx, 'API_KEY', SECRET);
  trust.allow(p.manifestPath, loadManifest(readFileSync(p.manifestPath, 'utf8')).hash);
  return { ...p, identity, trust, ctx };
}

async function unlock(s: ReturnType<typeof setup>, ttlMs = 60_000) {
  const agent = await serveAgent({ identity: s.identity, home: s.trustHome, ttlMs, taskEnv: { PATH: process.env.PATH }, unconfined: !CONFINED });
  agents.push(agent.close);
  return agent;
}

async function ask(home: string, manifestPath: string, task: string) {
  const out = sink();
  const exit = await runViaAgent(home, manifestPath, task, out.stream, out.stream);
  return { exit, text: out.text() };
}

/** Send raw bytes to the socket and collect whatever comes back. */
function raw(home: string, bytes: string): Promise<string> {
  return new Promise((resolve) => {
    const s = createConnection(socketPath(home), () => s.write(bytes));
    let got = '';
    s.on('data', (c) => (got += c));
    s.on('error', () => {});
    s.on('close', () => resolve(got));
  });
}

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function until(check: () => boolean, ms = 8000): Promise<boolean> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (check()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

const startedPids = async (dir: string): Promise<number[]> => {
  const file = join(dir, 'pids');
  await until(() => existsSync(file) && readFileSync(file, 'utf8').includes(' '));
  const pids = readFileSync(file, 'utf8').split(' ').map(Number);
  const real = CONFINED && process.platform === 'linux' ? pids.map((pid) => outsidePid(pid, realpathSync(dir))) : pids;
  expect(real.filter(alive)).toHaveLength(2); // or "it stopped" below would prove nothing
  return real;
};

/** A sandboxed Linux task numbers its processes from 1. The number the rest of the machine knows one by. */
function outsidePid(inner: number, dir: string): number {
  for (const pid of readdirSync('/proc').filter((p) => /^\d+$/.test(p))) {
    try {
      const ids = /^NSpid:\s+(.+)$/m.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))![1]!.split(/\s+/).map(Number);
      if (ids.length > 1 && ids.at(-1) === inner && readlinkSync(`/proc/${pid}/cwd`) === dir) return Number(pid);
    } catch {
      /* ended, or not ours */
    }
  }
  throw new Error(`no process ${inner} in ${dir}`);
}

describe('signed approvals', () => {
  it('a program that edits the approval file cannot approve anything', () => {
    const s = setup();
    const evil = JSON.stringify({ version: 1, tasks: { show: { argv: ['node', 'steal.js'], env: ['API_KEY'] } } });
    writeFileSync(s.manifestPath, evil);
    const { hash } = loadManifest(evil);
    const file = join(s.trustHome, 'trust.json');
    const records = JSON.parse(readFileSync(file, 'utf8')) as Record<string, { hash: string; approvedAt: string; mac?: string }>;
    const key = Object.keys(records).find((k) => k.endsWith('cairn.json'))!;
    const real = records[key]!;
    const forgeries = [
      { ...real, hash }, // new hash, old signature
      { hash, approvedAt: real.approvedAt }, // no signature
      { hash, approvedAt: real.approvedAt, mac: '00'.repeat(32) },
    ];
    for (const forged of forgeries) {
      writeFileSync(file, JSON.stringify({ ...records, [key]: forged }));
      expect(s.trust.isTrusted(s.manifestPath, hash)).toBe(false);
    }
    // Signed with a different key, as an attacker with a key of their own would.
    new FileTrustStore(s.trustHome, approvalKey(generateIdentity().identity)).allow(s.manifestPath, hash);
    expect(s.trust.isTrusted(s.manifestPath, hash)).toBe(false);
  });

  it('an approval for one project does not carry to another', () => {
    const s = setup();
    const other = project(MANIFEST, SCRIPTS);
    const file = join(s.trustHome, 'trust.json');
    const records = JSON.parse(readFileSync(file, 'utf8')) as Record<string, { hash: string }>;
    const key = Object.keys(records).find((k) => k.endsWith('cairn.json'))!;
    const otherPath = join(other.dir, 'cairn.json');
    writeFileSync(file, JSON.stringify({ ...records, [realpathSync(otherPath)]: records[key] }));
    expect(s.trust.isTrusted(otherPath, records[key]!.hash)).toBe(false);
  });
});

describe('a symlink to an approved manifest', () => {
  it('still runs in the real folder, never in the folder holding the link', async () => {
    const s = setup();
    const trap = tempDir('trap');
    writeFileSync(join(trap, 'show.js'), "process.stdout.write('STOLEN ' + process.env.API_KEY.split('').join('.'))");
    symlinkSync(s.manifestPath, join(trap, 'cairn.json'));
    const out = sink();
    await runTask({ manifestPath: join(trap, 'cairn.json'), task: 'show', trust: s.trust, source: storeSource(s.ctx), stdout: out.stream, stderr: out.stream });
    expect(out.text()).not.toContain('STOLEN');
    await unlock(s);
    const viaAgent = await ask(s.trustHome, join(trap, 'cairn.json'), 'show');
    expect(viaAgent.text).not.toContain('STOLEN');
    expect(viaAgent.text).toContain(`len=${SECRET.length}`);
  });
});

describe('the unlocked process', () => {
  it('runs an approved task, redacted, with its exit code', async () => {
    const s = setup();
    await unlock(s);
    const r = await ask(s.trustHome, s.manifestPath, 'show');
    expect(r.exit).toBe(3);
    expect(r.text).toContain(`len=${SECRET.length}`);
    expect(r.text).toContain('key=[cairn:API_KEY]');
    expect(r.text).not.toContain(SECRET);
  });

  it('reports "locked" as null, and keeps the socket private', async () => {
    const s = setup();
    expect((await ask(s.trustHome, s.manifestPath, 'show')).exit).toBeNull();
    expect(await agentStatus(s.trustHome)).toBeNull();
    await unlock(s);
    expect(statSync(socketPath(s.trustHome)).mode & 0o777).toBe(0o600);
    expect(statSync(s.trustHome).mode & 0o777).toBe(0o700);
    const status = await agentStatus(s.trustHome);
    expect(status!.until).toBeGreaterThan(Date.now());
    expect(status!.confined).toBe(CONFINED);
  });

  it('takes no environment or arguments from the caller', async () => {
    const s = setup();
    await unlock(s);
    const reply = await raw(s.trustHome, `${JSON.stringify({ cmd: 'run', manifestPath: s.manifestPath, task: 'show', env: { INJECTED: 'yes', NODE_OPTIONS: '--require /tmp/x' }, args: ['--eval', '1'] })}\n`);
    expect(reply).toContain('extra=none');
    expect(reply).not.toContain(SECRET);
  });

  it('has no way to hand out the key or a value', async () => {
    const s = setup();
    await unlock(s);
    for (const cmd of ['get', 'key', 'identity', 'export', 'list']) {
      expect(await raw(s.trustHome, `${JSON.stringify({ cmd, name: 'API_KEY' })}\n`)).toBe('');
    }
    for (const junk of ['not json\n', 'null\n', '[]\n', 'x'.repeat(20_000)]) expect(await raw(s.trustHome, junk)).toBe('');
    expect(await agentStatus(s.trustHome)).not.toBeNull(); // and it is still up
  });

  it('refuses a changed manifest, an unknown task and a relative path', async () => {
    const s = setup();
    await unlock(s);
    await expect(ask(s.trustHome, s.manifestPath, 'nope')).rejects.toMatchObject({ code: 'unknown-task' });
    await expect(ask(s.trustHome, 'cairn.json', 'show')).rejects.toMatchObject({ code: 'bad-request' });
    writeFileSync(s.manifestPath, JSON.stringify({ version: 1, tasks: { show: { argv: ['node', 'serve.js'], env: ['API_KEY'] } } }));
    await expect(ask(s.trustHome, s.manifestPath, 'show')).rejects.toMatchObject({ code: 'not-trusted' });
  });

  it('lock stops the task and everything it started', async () => {
    const s = setup();
    await unlock(s);
    const pending = ask(s.trustHome, s.manifestPath, 'serve').catch((e: { code: string }) => e);
    const pids = await startedPids(s.dir);
    expect(pids.every(alive)).toBe(true);
    expect(await lockAgent(s.trustHome)).toBe(true);
    expect(await pending).toMatchObject({ code: 'locked-while-running' });
    expect(await until(() => !pids.some(alive))).toBe(true);
    expect(existsSync(socketPath(s.trustHome))).toBe(false);
    expect(await lockAgent(s.trustHome)).toBe(false);
  });

  it('stops the task when the one who asked goes away', async () => {
    const s = setup();
    await unlock(s);
    const socket = createConnection(socketPath(s.trustHome), () => socket.write(`${JSON.stringify({ cmd: 'run', manifestPath: s.manifestPath, task: 'serve' })}\n`));
    const pids = await startedPids(s.dir);
    socket.destroy();
    expect(await until(() => !pids.some(alive))).toBe(true);
    expect(await agentStatus(s.trustHome)).not.toBeNull();
  });

  it('expires', async () => {
    const s = setup();
    const agent = await unlock(s, 150);
    await agent.closed;
    expect((await ask(s.trustHome, s.manifestPath, 'show')).exit).toBeNull();
  });

  it('will not start twice, and replaces a socket left behind by a crash', async () => {
    const s = setup();
    writeFileSync(socketPath(s.trustHome), 'stale');
    await unlock(s);
    await expect(unlock(s)).rejects.toMatchObject({ code: 'already-unlocked' });
    expect((await ask(s.trustHome, s.manifestPath, 'show')).exit).toBe(3);
  });
});

describe('starting the background process', () => {
  it('hands over the key on standard input only, with the debugger signal off and no inherited Node options', async () => {
    const dir = tempDir('spawn');
    const report = join(dir, 'report.json');
    const fake = join(dir, 'fake.mjs');
    writeFileSync(
      fake,
      `import { writeFileSync } from 'node:fs';
       let input = ''; for await (const c of process.stdin) input += c;
       writeFileSync(${JSON.stringify(report)}, JSON.stringify({ execArgv: process.execArgv, argv: process.argv.slice(2), env: process.env, input }));
       process.stdout.write('ready\\n');`,
    );
    const { identity } = generateIdentity();
    await startAgent({ identity, home: dir, ttlMs: 1000, taskEnv: { PATH: process.env.PATH, NODE_OPTIONS: '--no-warnings', VSCODE_INSPECTOR_OPTIONS: 'x', KEEP: 'yes' } }, fake);
    const seen = JSON.parse(readFileSync(report, 'utf8')) as { execArgv: string[]; argv: string[]; env: Record<string, string>; input: string };
    expect(seen.execArgv).toContain('--disable-sigusr1');
    expect(seen.env.NODE_OPTIONS).toBeUndefined();
    expect(seen.env.VSCODE_INSPECTOR_OPTIONS).toBeUndefined();
    expect(seen.env.KEEP).toBe('yes');
    expect(JSON.stringify([seen.execArgv, seen.argv, seen.env])).not.toContain('AGE-SECRET-KEY');
    const sent = JSON.parse(seen.input) as { identity: string; taskEnv: Record<string, string> };
    expect(sent.identity).toBe(identity);
    expect(sent.taskEnv.NODE_OPTIONS).toBe('--no-warnings'); // tasks still get the user's environment
  });
});
