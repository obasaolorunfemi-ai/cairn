// "cairn unlock": a background process that holds the unlocked key and does two things with it: running approved tasks,
// and saying whether a commit has a secret in it.
//
// Whoever can reach the socket (any program running as you) can ask for an approved task by name. They cannot ask for
// the key or a value, and they choose nothing else: not the arguments and not the environment, which is the one the
// unlock was started in. Output comes back redacted.
//
// Tasks it starts are sandboxed (see sandbox.ts), because the asker may be confined and may have edited their code.
//
// It answers about a commit only for secrets nobody could guess, and by name and place. Otherwise a caller could write
// a file of guesses and be told which was right.
//
// Limits: the process that asked cannot see the secrets in the reply, but a program running as you may still get them
// from the running task itself (its environment, or the code it runs, which that program may be able to edit).
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { createConnection, createServer, type Server, type Socket } from 'node:net';
import { dirname, isAbsolute, join } from 'node:path';
import { Writable } from 'node:stream';
import { CairnError } from './errors.js';
import { memoryIdentityStore } from './identity.js';
import { LeakLog } from './leaks.js';
import { runTask } from './run.js';
import { canConfine, sandboxAdvice } from './sandbox.js';
import { HistoryUnreadable, repositoryRoot } from './git.js';
import { scanCommit, type CommitCheck } from './scan.js';
import { openStore, storeSource } from './store.js';
import { approvalKey, FileTrustStore } from './trust.js';

export const DEFAULT_HOURS = 8;
const MAX_REQUEST = 8192;

export const socketPath = (home: string): string => join(home, 'agent.sock');

interface Reply {
  o?: string;
  e?: string;
  exit?: number;
  error?: string;
  code?: string;
  until?: number;
  confined?: boolean;
  check?: CommitCheck;
}

export interface AgentOptions {
  identity: string;
  home: string;
  ttlMs: number;
  /** The environment tasks start from. A sandboxed task receives only a few variables from it. */
  taskEnv: NodeJS.ProcessEnv;
  /** Run tasks with no sandbox. Only for a person who chose that when unlocking. */
  unconfined?: boolean;
  /** The home folder tasks are kept out of. Default: this account's. */
  userHome?: string;
}

/** Connect and send one request. Resolves null if no agent is listening. */
function request(home: string, message: object, onReply: (r: Reply, socket: Socket) => void): Promise<'closed' | null> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath(home));
    let connected = false;
    let buffer = '';
    socket.setEncoding('utf8');
    socket.once('connect', () => {
      connected = true;
      socket.write(`${JSON.stringify(message)}\n`);
    });
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      for (let nl = buffer.indexOf('\n'); nl !== -1; nl = buffer.indexOf('\n')) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        try {
          onReply(JSON.parse(line) as Reply, socket);
        } catch {
          socket.destroy();
        }
      }
    });
    socket.on('error', (e: NodeJS.ErrnoException) => {
      if (!connected && ['ENOENT', 'ECONNREFUSED', 'ENOTSOCK'].includes(e.code ?? '')) resolve(null); // nothing is listening
      else if (!connected) reject(new CairnError('agent-unreachable', `Could not reach the unlocked Cairn process (${e.code ?? 'error'}).`));
    });
    socket.on('close', () => resolve(connected ? 'closed' : null));
  });
}

export interface AgentStatus {
  until: number;
  /** Whether its tasks are sandboxed. */
  confined: boolean;
}

/** The current unlock, or null if locked. */
export async function agentStatus(home: string): Promise<AgentStatus | null> {
  let status: AgentStatus | null = null;
  await request(home, { cmd: 'status' }, (r, s) => {
    status = r.until === undefined ? null : { until: r.until, confined: r.confined === true };
    s.end();
  });
  return status;
}

/** End the unlock, stopping any task it is running. False if there was none. */
export async function lockAgent(home: string): Promise<boolean> {
  return (await request(home, { cmd: 'lock' }, (_r, s) => s.end())) !== null;
}

/** Ask the unlocked process to run a task. Null if there is none, so the caller can unlock for itself. */
export async function runViaAgent(home: string, manifestPath: string, task: string, stdout: Writable, stderr: Writable): Promise<number | null> {
  let exit: number | undefined;
  let failure: CairnError | undefined;
  const result = await request(home, { cmd: 'run', manifestPath, task }, (r, s) => {
    if (r.o !== undefined) stdout.write(r.o);
    if (r.e !== undefined) stderr.write(r.e);
    if (r.error !== undefined) failure = new CairnError(r.code ?? 'agent-error', r.error);
    if (r.exit !== undefined) exit = r.exit;
    if (r.error !== undefined || r.exit !== undefined) s.end();
  });
  if (result === null) return null;
  if (failure) throw failure;
  if (exit === undefined) throw new CairnError('locked-while-running', 'Cairn was locked while the task was running, so it was stopped.');
  return exit;
}

/** Ask the unlocked process whether a commit of `tree` would have a secret in it. Null if there is none. */
export async function checkViaAgent(home: string, dir: string, tree: string, stderr: Writable): Promise<CommitCheck | null> {
  let check: CommitCheck | undefined;
  let failure: CairnError | undefined;
  const result = await request(home, { cmd: 'check', dir, tree }, (r, s) => {
    if (r.e !== undefined) stderr.write(r.e);
    if (r.error !== undefined) failure = new CairnError(r.code ?? 'agent-error', r.error);
    if (r.check !== undefined) check = r.check;
    if (r.error !== undefined || r.check !== undefined) s.end();
  });
  if (result === null) return null;
  if (failure) throw failure;
  if (!check) throw new CairnError('agent-error', 'The unlocked Cairn process did not answer. If you have just updated Cairn, run "cairn lock", then "cairn unlock".');
  return check;
}

/** Hold the key and serve requests until locked or expired. */
export async function serveAgent(o: AgentOptions): Promise<{ closed: Promise<void>; close: () => void }> {
  // Fail closed: never run tasks unsandboxed unless that was asked for.
  if (!o.unconfined && !canConfine()) {
    throw new CairnError('no-sandbox', `${sandboxAdvice() ?? 'This machine cannot sandbox the tasks. (It cannot be done from inside another sandbox.)'} "cairn unlock --no-sandbox" runs them without one: only do that if nothing you distrust can edit your code.`);
  }
  const confine = o.unconfined ? undefined : { userHome: o.userHome ?? homedir(), cairnHome: o.home };
  const path = socketPath(o.home);
  if (Buffer.byteLength(path) > 100) throw new CairnError('path-too-long', `The folder ${o.home} has too long a path for a socket. Set CAIRN_HOME to a shorter one.`);
  mkdirSync(o.home, { recursive: true, mode: 0o700 });
  chmodSync(o.home, 0o700); // the folder is what keeps other accounts away from the socket
  if (await agentStatus(o.home)) throw new CairnError('already-unlocked', 'Cairn is already unlocked. Run "cairn lock" first.');
  rmSync(path, { force: true });

  const until = Date.now() + o.ttlMs;
  const trust = new FileTrustStore(o.home, approvalKey(o.identity));
  const running = new Set<AbortController>();
  const sockets = new Set<Socket>();
  let done: () => void;
  const closed = new Promise<void>((r) => (done = r));

  const run = async (socket: Socket, manifestPath: unknown, task: unknown): Promise<void> => {
    const send = (r: Reply): void => {
      if (!socket.destroyed) socket.write(`${JSON.stringify(r)}\n`);
    };
    const forward = (key: 'o' | 'e'): Writable =>
      new Writable({
        decodeStrings: false,
        write(chunk, _enc, cb) {
          send({ [key]: String(chunk) });
          cb();
        },
      });
    const controller = new AbortController();
    running.add(controller);
    socket.once('close', () => controller.abort()); // Ctrl-C in the asking terminal stops the task
    try {
      if (typeof manifestPath !== 'string' || typeof task !== 'string' || !isAbsolute(manifestPath)) throw new CairnError('bad-request', 'That request is not valid.');
      let real: string;
      try {
        real = realpathSync(manifestPath);
      } catch {
        throw new CairnError('no-manifest', `Cannot read the manifest at ${manifestPath}.`);
      }
      const leaks = new LeakLog(o.home, o.identity);
      const exit = await runTask({
        manifestPath: real,
        task,
        trust,
        source: storeSource({ dir: dirname(real), identity: memoryIdentityStore(o.identity), trust, leaks, warn: (m) => send({ e: `[cairn] ${m}\n` }) }),
        baseEnv: o.taskEnv,
        stdout: forward('o'),
        stderr: forward('e'),
        signal: controller.signal,
        detached: true,
        confine,
        onPrinted: (printed) => leaks.printed(printed, task),
      });
      if (exit !== 0 && confine) send({ e: '[cairn] This task ran sandboxed. If it was refused a file or variable, add it under the task\'s "sandbox" in cairn.json and approve again.\n' });
      send({ exit });
    } catch (e) {
      send(e instanceof CairnError ? { error: e.message, code: e.code } : { error: 'Something went wrong.' });
    } finally {
      running.delete(controller);
      socket.end();
    }
  };

  const check = (dir: unknown, tree: unknown): Reply & { notes: string[] } => {
    const notes: string[] = [];
    try {
      if (typeof dir !== 'string' || !isAbsolute(dir) || typeof tree !== 'string' || !/^[0-9a-f]{40,64}$/.test(tree)) throw new CairnError('bad-request', 'That request is not valid.');
      const real = realpathSync(dir);
      const secrets = openStore({ dir: real, identity: memoryIdentityStore(o.identity), trust, leaks: new LeakLog(o.home, o.identity), warn: (m) => notes.push(`[cairn] ${m}\n`) });
      const root = repositoryRoot(real);
      if (!root) throw new CairnError('no-repository', 'There is no git repository here.');
      return { check: scanCommit(root, tree, secrets, { unguessableOnly: true }), notes };
    } catch (e) {
      if (e instanceof HistoryUnreadable) return { error: 'Git could not say what is in this commit, so it was not checked.', code: 'unreadable', notes };
      return { ...(e instanceof CairnError ? { error: e.message, code: e.code } : { error: 'Something went wrong.' }), notes };
    }
  };

  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
    socket.setEncoding('utf8');
    let buffer = '';
    let handled = false;
    socket.on('data', (chunk: string) => {
      if (handled) return;
      buffer += chunk;
      const nl = buffer.indexOf('\n');
      if (nl === -1) {
        if (buffer.length > MAX_REQUEST) socket.destroy();
        return;
      }
      handled = true;
      let m: { cmd?: unknown; manifestPath?: unknown; task?: unknown; dir?: unknown; tree?: unknown };
      try {
        m = JSON.parse(buffer.slice(0, nl)) as typeof m;
      } catch {
        socket.destroy();
        return;
      }
      if (Date.now() >= until) close(); // a sleeping computer can delay the timer
      else if (m?.cmd === 'status') socket.end(`${JSON.stringify({ until, confined: confine !== undefined })}\n`);
      else if (m?.cmd === 'lock') socket.end(`${JSON.stringify({ exit: 0 })}\n`, () => close());
      else if (m?.cmd === 'run') void run(socket, m.manifestPath, m.task);
      else if (m?.cmd === 'check') {
        const { notes, ...reply } = check(m.dir, m.tree);
        socket.end([...notes.map((e) => ({ e })), reply].map((r) => `${JSON.stringify(r)}\n`).join(''));
      } else socket.destroy();
    });
  });

  let closing = false;
  const close = (): void => {
    if (closing) return;
    closing = true;
    clearTimeout(timer);
    for (const c of running) c.abort();
    for (const s of sockets) s.destroy();
    server.close(() => done());
    rmSync(path, { force: true });
  };
  const timer = setTimeout(close, o.ttlMs);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(path, () => resolve());
  });
  chmodSync(path, 0o600);
  if (!existsSync(path)) throw new CairnError('agent-unreachable', 'The socket could not be created.');
  return { closed, close };
}

/** The body of the background process: take the key on standard input (never arguments or environment), then serve. */
export async function agentProcess(): Promise<number> {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  let agent: Awaited<ReturnType<typeof serveAgent>>;
  try {
    agent = await serveAgent(JSON.parse(input) as AgentOptions);
  } catch (e) {
    process.stdout.write(`${e instanceof CairnError ? e.message : 'The unlock could not start.'}\n`);
    return 1;
  }
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(signal, agent.close);
  process.stdout.write('ready\n');
  await agent.closed;
  return 0;
}

/** Start the background process and wait until it is listening. `bin` is Cairn's own command-line entry point. */
export function startAgent(o: AgentOptions, bin: string): Promise<void> {
  // The holder of the key must not inherit options that open a debugger or load other code into it. Tasks still get
  // the user's environment, through taskEnv.
  const env = { ...o.taskEnv };
  delete env.NODE_OPTIONS;
  delete env.VSCODE_INSPECTOR_OPTIONS;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--disable-sigusr1', bin, '__agent'], { cwd: '/', env, detached: true, stdio: ['pipe', 'pipe', 'ignore'] });
    let said = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      said += chunk;
      if (!said.includes('\n')) return;
      const line = said.slice(0, said.indexOf('\n'));
      child.stdout.destroy();
      child.unref();
      if (line === 'ready') resolve();
      else reject(new CairnError('unlock-failed', line));
    });
    child.once('error', () => reject(new CairnError('unlock-failed', 'The unlock could not start.')));
    child.once('exit', () => reject(new CairnError('unlock-failed', said.trim() || 'The unlock could not start.')));
    child.stdin.end(JSON.stringify(o));
  });
}
