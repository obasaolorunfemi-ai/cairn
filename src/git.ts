// Running git on the person's own repository, outside any sandbox. Plumbing commands only: they start no pager, no
// signature checker and no file watcher, whatever the settings say. Nothing is fetched.
import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';

/** What git printed, or null if it failed or is not installed. */
export function git(dir: string, args: string[], input = '', extra: NodeJS.ProcessEnv = {}): Buffer | null {
  const env: NodeJS.ProcessEnv = { GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C' };
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_') && k !== 'LC_ALL') env[k] = v;
  Object.assign(env, extra);
  const r = spawnSync('git', ['--no-optional-locks', '--no-replace-objects', '-c', 'core.fsmonitor=false', ...args], {
    cwd: dir, env, input, maxBuffer: 1 << 30, timeout: 60_000, stdio: ['pipe', 'pipe', 'ignore'],
  });
  return r.status === 0 ? r.stdout : null;
}

const lines = (out: Buffer | null): string[] => (out ? out.toString('utf8').split('\n').filter(Boolean) : []);

const ALL = ['--all'];
export const MAX_BLOB = 32 * 1024 * 1024;

const BATCH = 64 * 1024 * 1024;

/** Git could not give a whole answer, so nothing may be concluded from what is not in it. */
export class HistoryUnreadable extends Error {}

/** As `git`, where a failure must not pass for "nothing there". */
function ask(dir: string, args: string[], input = '', extra: NodeJS.ProcessEnv = {}): Buffer {
  const out = git(dir, args, input, extra);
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
  for (const { bytes } of inBatches(dir, sizes)) yield bytes;
}

function* objects(dir: string, ids: string[]): Generator<{ id: string; bytes: Buffer }> {
  if (!ids.length) return;
  const out = ask(dir, ['cat-file', '--batch'], ids.map((id) => `${id}\n`).join(''));
  for (let at = 0; at < out.length; ) {
    const end = out.indexOf(10, at); // "<id> <type> <size>", the contents, a line end
    const [id, , length] = out.toString('latin1', at, end).split(' ');
    const size = Number(length);
    if (!Number.isInteger(size)) throw new HistoryUnreadable('a version could not be read');
    yield { id: id as string, bytes: out.subarray(end + 1, end + 1 + size) };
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

/** The top folder of the repository `dir` is in, or null outside one. */
export function repositoryRoot(dir: string): string | null {
  const out = git(dir, ['rev-parse', '--show-toplevel']);
  return out ? out.toString('utf8').replace(/\n$/, '') : null;
}

/** Read these objects a part at a time. */
function* inBatches(dir: string, sizes: Map<string, number>): Generator<{ id: string; bytes: Buffer }> {
  let batch: string[] = [];
  let total = 0;
  for (const [id, size] of sizes) {
    if (total + size > BATCH) {
      yield* objects(dir, batch);
      batch = [];
      total = 0;
    }
    batch.push(id);
    total += size;
  }
  yield* objects(dir, batch);
}

function describeObjects(dir: string, ids: string[]): Array<{ id: string; type: string; size: number }> {
  if (!ids.length) return [];
  return lines(ask(dir, ['cat-file', '--batch-check'], ids.map((id) => `${id}\n`).join(''))).map((line) => {
    const [id = '', type = '', size] = line.split(' ');
    if (type === 'missing' || !Number.isInteger(Number(size))) throw new HistoryUnreadable('an object is named in the history but is not here');
    return { id, type, size: Number(size) };
  });
}

export interface HistoryObjects {
  shallow: boolean;
  /** How many versions are too large to read. */
  large: number;
  /** Every version of every file, and every commit and tag message. */
  read: () => Iterable<{ id: string; path: string; bytes: Buffer }>;
}

/** Everything git has on any branch, tag or stash, and in the commits those pointed at before. */
export function historyObjects(root: string): HistoryObjects {
  const paths = new Map<string, string>();
  for (const line of lines(ask(root, ['rev-list', '--objects', '--all', '--reflog']))) {
    const space = line.indexOf(' ');
    paths.set(space === -1 ? line : line.slice(0, space), space === -1 ? '' : line.slice(space + 1));
  }
  const kinds = new Map<string, string>();
  const sizes = new Map<string, number>();
  let large = 0;
  for (const { id, type, size } of describeObjects(root, [...paths.keys()])) {
    if (type === 'tree') continue;
    kinds.set(id, type);
    if (size > MAX_BLOB) large++;
    else sizes.set(id, size);
  }
  return {
    shallow: git(root, ['rev-parse', '--is-shallow-repository'])?.toString().trim() === 'true',
    large,
    *read() {
      for (const { id, bytes } of inBatches(root, sizes)) {
        yield { id, bytes, path: kinds.get(id) === 'commit' ? 'a commit message' : kinds.get(id) === 'tag' ? 'a tag message' : (paths.get(id) || 'an unnamed file') };
      }
    },
  };
}

/** What the remote branches this clone knows of lead to. */
export const pushedObjects = (root: string): Set<string> => new Set(lines(ask(root, ['rev-list', '--objects', '--remotes'])).map((l) => l.split(' ')[0] as string));

/** Where git looks for this repository's hooks, or null if its settings send it to a folder of their own. */
export function hooksFolder(root: string): string | null {
  if (lines(git(root, ['config', '--get', 'core.hooksPath'])).length) return null;
  return resolve(root, lines(ask(root, ['rev-parse', '--git-path', 'hooks']))[0] as string);
}

/** The tree a commit would be made of now. Git hands a hook its own index when only some files are being committed. */
export function stagedTree(root: string, index = process.env.GIT_INDEX_FILE): string {
  return ask(root, ['write-tree'], '', index ? { GIT_INDEX_FILE: index } : {}).toString('utf8').trim();
}

/** The files that are new or different in `tree`, compared with the current commit. */
export function treeChanges(root: string, tree: string): { files: Iterable<{ paths: string[]; bytes: Buffer }>; large: string[] } {
  const head = lines(git(root, ['rev-parse', '--verify', '-q', 'HEAD^{tree}']))[0] ?? ask(root, ['mktree']).toString('utf8').trim();
  const fields = ask(root, ['diff-tree', '-r', '-z', '--raw', '--no-renames', '--diff-filter=d', head, tree]).toString('utf8').split('\0');
  const paths = new Map<string, string[]>();
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [, mode, , id = ''] = (fields[i] as string).split(' '); // ":<old mode> <mode> <old id> <id> <status>"
    if (mode !== '160000') paths.set(id, [...(paths.get(id) ?? []), fields[i + 1] as string]); // not a submodule
  }
  const sizes = new Map<string, number>();
  const large: string[] = [];
  for (const { id, size } of describeObjects(root, [...paths.keys()])) {
    if (size > MAX_BLOB) large.push(...(paths.get(id) ?? []));
    else sizes.set(id, size);
  }
  return {
    large,
    files: (function* () {
      for (const { id, bytes } of inBatches(root, sizes)) yield { paths: paths.get(id) ?? [], bytes };
    })(),
  };
}
