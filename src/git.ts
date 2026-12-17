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

/** Every version of `path` in the commits that `revs` lead to. */
function versions(path: string, revs: string[]): Buffer[] {
  if (!revs.length) return [];
  const dir = dirname(path);
  const commits = lines(git(dir, ['rev-list', '--full-history', ...(revs === ALL ? ['--all'] : ['--stdin']), '--', basename(path)], revs === ALL ? '' : `${revs.join('\n')}\n`));
  if (!commits.length) return [];
  const checked = lines(git(dir, ['cat-file', '--batch-check'], commits.map((c) => `${c}:./${basename(path)}\n`).join('')));
  const ids = new Set<string>();
  for (const line of checked) {
    const [id, type, size] = line.split(' ');
    if (id && type === 'blob' && Number(size) <= MAX_BLOB) ids.add(id);
  }
  const out = git(dir, ['cat-file', '--batch'], [...ids].map((id) => `${id}\n`).join(''));
  const found: Buffer[] = [];
  for (let at = 0; out && at < out.length; ) {
    const end = out.indexOf(10, at); // "<id> blob <size>", the contents, a line end
    const size = Number(out.toString('latin1', at, end).split(' ')[2]);
    found.push(out.subarray(end + 1, end + 1 + size));
    at = end + 1 + size + 1;
  }
  return found;
}

/** Every commit a branch has pointed at, going by its log, which keeps both ends of each move. */
function pastTips(dir: string, ref: string): string[] {
  const tips = lines(git(dir, ['rev-list', '-g', ref, '--']));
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
  past: () => Buffer[];
  /** Versions in the commits this branch leads to now. */
  here: () => Buffer[];
  /** Versions anywhere, on any branch or tag. */
  anywhere: () => Buffer[];
}

/** What git knows of a file's past, or null outside a repository. */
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
