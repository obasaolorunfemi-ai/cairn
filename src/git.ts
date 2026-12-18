// Running git on the person's own repository, outside any sandbox. Plumbing commands only: they start no pager, no
// signature checker and no file watcher, whatever the settings say. Nothing is fetched.
import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';

/** What git printed, or null if it failed or is not installed. */
export function git(dir: string, args: string[], input = ''): Buffer | null {
  const env: NodeJS.ProcessEnv = { GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C' };
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_') && k !== 'LC_ALL') env[k] = v;
  const r = spawnSync('git', ['--no-optional-locks', '--no-replace-objects', '-c', 'core.fsmonitor=false', ...args], {
    cwd: dir, env, input, maxBuffer: 1 << 30, timeout: 60_000, stdio: ['pipe', 'pipe', 'ignore'],
  });
  return r.status === 0 ? r.stdout : null;
}

const lines = (out: Buffer | null): string[] => (out ? out.toString('utf8').split('\n').filter(Boolean) : []);

const ALL = ['--all'];
const MAX_BLOB = 32 * 1024 * 1024;

const BATCH = 64 * 1024 * 1024;

/** Git could not give a whole answer, so nothing may be concluded from what is not in it. */
export class HistoryUnreadable extends Error {}

/** As `git`, where a failure must not pass for "nothing there". */
function ask(dir: string, args: string[], input = ''): Buffer {
  const out = git(dir, args, input);
  if (!out) throw new HistoryUnreadable(`git ${args[0]} failed`);
  return out;
}

/** Every version of `path` in the commits that `revs` lead to. Read a part at a time: junk packs small and unpacks huge. */
function* versions(path: string, revs: string[]): Generator<Buffer> {
  const dir = dirname(path);
  const commits = lines(ask(dir, ['rev-list', '--full-history', ...(revs === ALL ? ['--all'] : ['--stdin']), '--', basename(path)], revs === ALL ? '' : `${revs.join('\n')}\n`));
  if (!commits.length) return;
  const names = commits.map((c) => `${c}:./${basename(path)}`);
  const sizes = new Map<string, number>();
  lines(ask(dir, ['cat-file', '--batch-check'], names.map((n) => `${n}\n`).join(''))).forEach((line, i) => {
    const [id, type, size] = line.split(' ');
    if (id && type === 'blob') {
      if (Number(size) <= MAX_BLOB) sizes.set(id, Number(size));
    } else if (git(dir, ['rev-parse', '-q', '--verify', names[i] as string])) {
      throw new HistoryUnreadable('a version is named in the history but is not here'); // not just a commit that deleted it
    }
  });
  let batch: string[] = [];
  let total = 0;
  for (const [id, size] of sizes) {
    if (total + size > BATCH) {
      yield* contents(dir, batch);
      batch = [];
      total = 0;
    }
    batch.push(id);
    total += size;
  }
  yield* contents(dir, batch);
}

function* contents(dir: string, ids: string[]): Generator<Buffer> {
  if (!ids.length) return;
  const out = ask(dir, ['cat-file', '--batch'], ids.map((id) => `${id}\n`).join(''));
  for (let at = 0; at < out.length; ) {
    const end = out.indexOf(10, at); // "<id> blob <size>", the contents, a line end
    const size = Number(out.toString('latin1', at, end).split(' ')[2]);
    if (!Number.isInteger(size)) throw new HistoryUnreadable('a version could not be read');
    yield out.subarray(end + 1, end + 1 + size);
    at = end + 1 + size + 1;
  }
}

/** Every commit a branch has pointed at, going by its log, which keeps both ends of each move. */
function pastTips(dir: string, ref: string): string[] {
  const tips = lines(ask(dir, ['rev-list', '-g', ref, '--']));
  const log = lines(git(dir, ['rev-parse', '--git-path', `logs/${ref}`]))[0];
  try {
    for (const line of readFileSync(resolve(dir, log ?? ''), 'utf8').split('\n')) tips.push(...line.split(' ', 2));
  } catch {
    /* kept in another format: the list above has all but the oldest */
  }
  // A commit git has since thrown away would make the whole question fail.
  const named = [...new Set(tips)].filter((id) => /^[0-9a-f]{40,64}$/.test(id));
  return lines(git(dir, ['cat-file', '--batch-check'], named.map((id) => `${id}\n`).join(''))).flatMap((l) => (l.split(' ')[1] === 'commit' ? [l.split(' ')[0] as string] : []));
}

export interface FileHistory {
  /** Which branch and commit this is the history of. */
  place: string;
  /** Versions on this branch, and any that it, or the remote one it follows, led to before being moved back. */
  past: () => Iterable<Buffer>;
  /** Versions in the commits this branch leads to now. */
  here: () => Iterable<Buffer>;
  /** Versions anywhere, on any branch or tag. */
  anywhere: () => Iterable<Buffer>;
}

/** What git knows of a file's past, or null outside a repository. Reading it throws HistoryUnreadable if any is missing. */
export function fileHistory(file: string): FileHistory | null {
  const path = realpathSync(file);
  const dir = dirname(path);
  const head = lines(git(dir, ['rev-parse', '--verify', '-q', 'HEAD^{commit}']))[0];
  if (!head) return null;
  const branch = lines(git(dir, ['symbolic-ref', '-q', 'HEAD']))[0];
  return {
    place: `${branch ?? ''}@${head}`,
    past: () => {
      const follows = branch && lines(git(dir, ['for-each-ref', '--format=%(upstream)', branch]))[0];
      return versions(path, [head, ...[branch, follows].flatMap((ref) => (ref ? pastTips(dir, ref) : []))]);
    },
    here: () => versions(path, [head]),
    anywhere: () => versions(path, ALL),
  };
}
