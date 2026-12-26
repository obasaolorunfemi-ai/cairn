import { spawn } from 'node:child_process';
import { closeSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { constants as osConstants, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import type { Writable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { CairnError } from './errors.js';
import { loadManifest } from './manifest.js';
import { createRedactor } from './redact.js';
import { lendGit, type LentGit } from './lendgit.js';
import { confinedCommand, confinedEnv, holdGitPlace, newRepositories, type Confined, type Confinement } from './sandbox.js';
import type { SecretSource } from './source.js';
import type { TrustStore } from './trust.js';

export interface RunOptions {
  manifestPath: string;
  task: string;
  source: SecretSource;
  trust: TrustStore;
  /** The environment the task starts from. Defaults to this process's. */
  baseEnv?: NodeJS.ProcessEnv;
  stdout?: Writable;
  stderr?: Writable;
  /** Aborting stops the task. */
  signal?: AbortSignal;
  /** Start the task in its own process group with no input, so that stopping it also stops what it started. */
  detached?: boolean;
  /** Run the task inside the sandbox, with a minimal environment and its own temporary folder. */
  confine?: Confinement;
  /** Given, when the task ends, the secrets it printed, by name. They were hidden; a person should still know. */
  onPrinted?: (printed: Record<string, string>) => void;
}

/**
 * Runs one named task from an approved manifest. The task's program starts directly (no shell) with exactly the secrets
 * the manifest lists for it, in its own environment only, and everything it prints passes through the redactor.
 * Returns the program's exit code.
 */
export async function runTask(o: RunOptions): Promise<number> {
  // The real path, because the task runs in the manifest's folder: through a symlink, an approved manifest could
  // otherwise be run in a folder holding someone else's scripts.
  let path: string;
  let text: string;
  try {
    path = realpathSync(resolve(o.manifestPath));
    text = readFileSync(path, 'utf8');
  } catch {
    throw new CairnError('no-manifest', `Cannot read the manifest at ${resolve(o.manifestPath)}.`);
  }
  const { manifest, hash } = loadManifest(text);
  if (!o.trust.isTrusted(path, hash)) {
    throw new CairnError('not-trusted', 'This manifest has not been approved, or it changed since it was. Read it, then run "cairn allow" yourself in a terminal.');
  }
  const task = manifest.tasks[o.task];
  if (!task) throw new CairnError('unknown-task', `There is no task "${o.task}". Tasks: ${Object.keys(manifest.tasks).join(', ')}.`);

  const values: Record<string, string> = {};
  const missing: string[] = [];
  for (const name of task.env) {
    const v = await o.source.get(name);
    if (v === undefined || v === '') missing.push(name);
    else values[name] = v;
  }
  if (missing.length) throw new CairnError('missing-secret', `No value is stored for: ${missing.join(', ')}.`);

  const tmp = o.confine ? realpathSync(mkdtempSync(join(tmpdir(), 'cairn-task-'))) : undefined;
  const base = o.baseEnv ?? process.env;
  // Least privilege: a secret this task was not given is removed even if it is set in the surrounding environment.
  const env: NodeJS.ProcessEnv = tmp ? confinedEnv(base, task.sandbox?.env ?? [], tmp) : { ...base };
  for (const t of Object.values(manifest.tasks)) for (const n of t.env) delete env[n];
  Object.assign(env, values);

  const redactor = createRedactor(values);
  const out = o.stdout ?? process.stdout;
  const err = o.stderr ?? process.stderr;

  let releaseGit = (): void => {};
  const note = (message: string): void => void err.write(`[cairn] ${message}\n`);
  const started = Date.now();
  const cleanup = (): void => {
    releaseGit();
    releaseGit = () => {};
    for (const message of lent?.finish() ?? []) note(message);
    lent = undefined;
    if (tmp) for (const made of newRepositories(dirname(path), started)) note(`This task made or changed a git repository at ${made}. Git obeys the settings in it, so look at them before running git there.`);
    if (tmp) rmSync(tmp, { recursive: true, force: true });
  };
  let lent: LentGit | undefined;
  let command: Confined = { file: task.argv[0] as string, args: task.argv.slice(1) };
  try {
    if (o.confine && tmp) {
      if (process.platform === 'linux' && task.sandbox?.commit) lent = lendGit(dirname(path));
      else releaseGit = holdGitPlace(dirname(path));
      command = confinedCommand(task.argv, { ...o.confine, project: dirname(path), tmp, allow: task.sandbox ?? {}, ...(lent ? { gitArgs: lent.args } : {}) });
    }
  } catch (e) {
    cleanup();
    throw e;
  }
  if (o.signal?.aborted) {
    cleanup();
    return 130;
  }
  return new Promise<number>((resolveRun, rejectRun) => {
    let filter: number | undefined;
    if (command.filter && tmp) {
      writeFileSync(join(tmp, 'filter'), command.filter);
      filter = openSync(join(tmp, 'filter'), 'r');
      rmSync(join(tmp, 'filter'));
    }
    const child = spawn(command.file, command.args, {
      cwd: dirname(path),
      env,
      shell: false,
      detached: o.detached ?? false,
      stdio: [o.detached ? 'ignore' : 'inherit', 'pipe', 'pipe', ...(filter === undefined ? [] : [filter])],
    });
    if (filter !== undefined) closeSync(filter);
    let escalate: NodeJS.Timeout | undefined;
    const kill = (signal: NodeJS.Signals): void => {
      try {
        if (o.detached && child.pid) process.kill(-child.pid, signal);
        else child.kill(signal);
      } catch {
        /* already gone */
      }
    };
    const stop = (): void => {
      kill('SIGTERM');
      escalate = setTimeout(() => kill('SIGKILL'), 3000);
    };
    o.signal?.addEventListener('abort', stop, { once: true });
    const pipes: Array<{ stream: Writable; decode: StringDecoder; redact: ReturnType<typeof redactor.stream> }> = [];
    const wire = (src: NodeJS.ReadableStream | null, dest: Writable): void => {
      if (!src) return;
      const p = { stream: dest, decode: new StringDecoder('utf8'), redact: redactor.stream() };
      pipes.push(p);
      src.on('data', (chunk: Buffer) => {
        const safe = p.redact.write(p.decode.write(chunk));
        if (safe) dest.write(safe);
      });
    };
    wire(child.stdout, out);
    wire(child.stderr, err);
    child.once('error', (e: NodeJS.ErrnoException) => {
      cleanup();
      rejectRun(new CairnError('spawn-failed', `Could not start "${task.argv[0]}" (${e.code ?? 'error'}).`));
    });
    child.once('close', (code, signal) => {
      clearTimeout(escalate);
      o.signal?.removeEventListener('abort', stop);
      for (const p of pipes) {
        const rest = p.redact.write(p.decode.end()) + p.redact.flush();
        if (rest) p.stream.write(rest);
      }
      cleanup(); // after its last words, so that what Cairn says about the task comes below them
      if (command.noSockets && code !== 0) note('Unix sockets were refused to this task, because other programs here listen on ones it could reach. If it needs them, approve "sockets": true under its "sandbox".');
      for (const [name, places] of redactor.replaced) note(`${name} was in this task's output and was hidden (${places} place${places === 1 ? '' : 's'}). Find what prints it: run without Cairn, or sent to a log, it would show.`);
      if (redactor.replaced.size) o.onPrinted?.(Object.fromEntries(Object.entries(values).filter(([name]) => redactor.replaced.has(name))));
      resolveRun(code ?? (signal ? 128 + ((osConstants.signals as Record<string, number>)[signal] ?? 0) : 1));
    });
  });
}
