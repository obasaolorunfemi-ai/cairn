import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { CairnError } from './errors.js';
import type { Allowances } from './sandbox.js';

/** One thing a person or agent may ask Cairn to run, and the secret names it receives. Nothing else gets secrets. */
export interface Task {
  /** The program and its arguments. Never a shell string: Cairn starts it directly, so `;`, `&&` and `$()` mean nothing. */
  argv: string[];
  /** Names of the secrets this task receives, in its environment. */
  env: string[];
  /** Extra access when "cairn unlock" runs it sandboxed. */
  sandbox?: Allowances;
}

export interface Manifest {
  version: 1;
  tasks: Record<string, Task>;
}

export interface Problem {
  task?: string;
  code: 'install-with-secrets' | 'unsafe-task';
  message: string;
}

const TASK_NAME = /^[A-Za-z0-9][A-Za-z0-9:_-]*$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

// Package managers: the verbs that fetch and run third-party code (the Nx attack ran from a postinstall script).
const FETCH_VERBS: Record<string, Set<string>> = {
  npm: new Set(['install', 'i', 'ci', 'add', 'update', 'up', 'upgrade', 'exec', 'x', 'create', 'init', 'publish', 'link', 'rebuild']),
  pnpm: new Set(['install', 'i', 'add', 'update', 'up', 'upgrade', 'dlx', 'exec', 'create', 'publish', 'rebuild']),
  yarn: new Set(['install', 'add', 'up', 'upgrade', 'dlx', 'create', 'publish']),
  bun: new Set(['install', 'i', 'add', 'update', 'x', 'create', 'publish']),
  pip: new Set(['install', 'download']),
  pip3: new Set(['install', 'download']),
  uv: new Set(['sync', 'add', 'pip', 'tool', 'x']),
  poetry: new Set(['install', 'add', 'update']),
  cargo: new Set(['install', 'add']),
  gem: new Set(['install']),
  bundle: new Set(['install', 'update', 'add']),
  composer: new Set(['install', 'update', 'require']),
  go: new Set(['get', 'install']),
  brew: new Set(['install', 'upgrade']),
};
const ALWAYS_FETCH = new Set(['npx', 'bunx', 'pnpx']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'fish', 'dash', 'ksh', 'csh', 'tcsh', 'cmd', 'powershell', 'pwsh', 'nu']);
const DUMPERS = new Set(['env', 'printenv', 'ps', 'set', 'export', 'eval', 'xargs', 'sudo', 'doas', 'su', 'top', 'htop', 'lsof']);
const INTERPRETER = /^(node|nodejs|python[\d.]*|ruby|perl|php|deno|bun|lua|rscript)$/;
const INLINE_FLAGS = new Set(['-e', '-c', '-p', '-pe', '-E', '--eval', '--print']);

const ALLOWANCE_KEYS = ['read', 'write', 'env'] as const;

function parseAllowances(name: string, raw: unknown, problems: string[]): Allowances | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    problems.push(`task "${name}": "sandbox" must be an object`);
    return undefined;
  }
  const out: Allowances = {};
  for (const [key, list] of Object.entries(raw as Record<string, unknown>)) {
    if (key === 'commit' || key === 'sockets') {
      if (typeof list !== 'boolean') problems.push(`task "${name}": "sandbox.${key}" must be true or false`);
      else if (list) out[key] = true;
      continue;
    }
    if (!(ALLOWANCE_KEYS as readonly string[]).includes(key)) {
      problems.push(`task "${name}": "sandbox" has unknown key "${key}"`);
      continue;
    }
    if (!Array.isArray(list) || !list.every((v) => typeof v === 'string')) {
      problems.push(`task "${name}": "sandbox.${key}" must be a list of strings`);
      continue;
    }
    const values = list as string[];
    if (key === 'env') {
      if (!values.every((v) => ENV_NAME.test(v))) problems.push(`task "${name}": "sandbox.env" must be variable names`);
    } else if (!values.every((v) => /^(\/|~\/)[^\0]*[^/\0]$/.test(v) && !v.split('/').includes('..') && !v.split('/').includes('.'))) {
      // Never the whole disk or the whole home folder.
      problems.push(`task "${name}": "sandbox.${key}" paths must be "/folder" or "~/folder", without "..", "." or a trailing slash`);
    }
    out[key as (typeof ALLOWANCE_KEYS)[number]] = values;
  }
  return out;
}

const exe = (argv0: string): string => basename(argv0).toLowerCase().replace(/\.exe$/, '');

function fail(messages: string[]): never {
  throw new CairnError('manifest-invalid', `The manifest is not valid:\n- ${messages.join('\n- ')}`);
}

/** Read and shape-check a manifest. Throws `manifest-invalid` listing every structural problem. */
export function parseManifest(text: string): Manifest {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    fail(['it is not valid JSON']);
  }
  const problems: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) fail(['the top level must be an object']);
  const top = raw as Record<string, unknown>;
  for (const k of Object.keys(top)) if (k !== 'version' && k !== 'tasks') problems.push(`unknown top-level key "${k}"`);
  if (top.version !== 1) problems.push('"version" must be 1');
  const tasksIn = top.tasks;
  const tasks: Record<string, Task> = {};
  if (typeof tasksIn !== 'object' || tasksIn === null || Array.isArray(tasksIn) || Object.keys(tasksIn).length === 0) {
    problems.push('"tasks" must be an object with at least one task');
  } else {
    for (const [name, t] of Object.entries(tasksIn as Record<string, unknown>)) {
      if (!TASK_NAME.test(name)) problems.push(`task name "${name}" may use letters, digits, ":", "_" and "-" only`);
      if (typeof t !== 'object' || t === null || Array.isArray(t)) {
        problems.push(`task "${name}" must be an object`);
        continue;
      }
      const task = t as Record<string, unknown>;
      for (const k of Object.keys(task)) if (k !== 'argv' && k !== 'env' && k !== 'sandbox') problems.push(`task "${name}" has unknown key "${k}"`);
      const argv = task.argv;
      if (!Array.isArray(argv) || argv.length === 0 || !argv.every((a) => typeof a === 'string' && a.length > 0)) {
        problems.push(`task "${name}": "argv" must be a non-empty array of non-empty strings`);
        continue;
      }
      if (argv.length === 1 && /\s/.test(argv[0] as string)) {
        problems.push(`task "${name}": "argv" looks like a shell command in one string; write it as an array, e.g. ["npm","run","dev"]`);
      }
      const env = task.env ?? [];
      if (!Array.isArray(env) || !env.every((n) => typeof n === 'string' && ENV_NAME.test(n)) || new Set(env).size !== env.length) {
        problems.push(`task "${name}": "env" must be a list of unique variable names`);
        continue;
      }
      const sandbox = parseAllowances(name, task.sandbox, problems);
      tasks[name] = { argv: argv as string[], env: env as string[], ...(sandbox ? { sandbox } : {}) };
    }
  }
  if (problems.length) fail(problems);
  return { version: 1, tasks };
}

/** Policy checks: tasks that would hand a secret to code Cairn cannot vouch for. Returns every problem found. */
export function lintManifest(m: Manifest): Problem[] {
  const out: Problem[] = [];
  for (const [name, task] of Object.entries(m.tasks)) {
    if (task.env.length === 0) continue;
    const prog = exe(task.argv[0] as string);
    const firstArg = task.argv.slice(1).find((a) => !a.startsWith('-'));
    if (ALWAYS_FETCH.has(prog) || (FETCH_VERBS[prog] && firstArg && FETCH_VERBS[prog]!.has(firstArg))) {
      out.push({
        task: name,
        code: 'install-with-secrets',
        message: `"${name}" installs or fetches packages and also receives secrets. Install scripts from other people's code run with whatever the task is given; give install tasks no "env".`,
      });
    }
    if (SHELLS.has(prog) || DUMPERS.has(prog)) {
      out.push({
        task: name,
        code: 'unsafe-task',
        message: `"${name}" starts "${prog}" with secrets. A shell or environment dumper hands them to whoever types the next command.`,
      });
    }
    if (INTERPRETER.test(prog) && task.argv.some((a) => INLINE_FLAGS.has(a))) {
      out.push({
        task: name,
        code: 'unsafe-task',
        message: `"${name}" runs inline code with secrets. Put the code in a file in the repository so it is part of what was approved.`,
      });
    }
  }
  return out;
}

/** Parse, then refuse if the policy checks find anything. What `run` and `allow` use. */
export function loadManifest(text: string): { manifest: Manifest; hash: string } {
  const manifest = parseManifest(text);
  const problems = lintManifest(manifest);
  if (problems.length) throw new CairnError('manifest-unsafe', `The manifest would hand secrets to unsafe tasks:\n- ${problems.map((p) => p.message).join('\n- ')}`);
  return { manifest, hash: manifestHash(manifest) };
}

/** A fingerprint of what the manifest means (key order and the order of an env list do not change it; an argument does). */
export function manifestHash(m: Manifest): string {
  const tasks: Record<string, Task> = {};
  for (const name of Object.keys(m.tasks).sort()) {
    const t = m.tasks[name] as Task;
    // Allowances are part of what is approved: widening them must need approving again.
    const sandbox = t.sandbox && {
      ...Object.fromEntries(ALLOWANCE_KEYS.map((k) => [k, [...(t.sandbox?.[k] ?? [])].sort()])),
      ...(t.sandbox.commit ? { commit: true } : {}), // absent otherwise, so older approvals stay good
      ...(t.sandbox.sockets ? { sockets: true } : {}),
    };
    tasks[name] = { argv: t.argv, env: [...t.env].sort(), ...(sandbox ? { sandbox } : {}) };
  }
  return createHash('sha256').update(JSON.stringify({ version: 1, tasks })).digest('hex');
}
