// Letting a sandboxed Linux task commit, when the approved manifest says it may.
//
// The task cannot have the real .git to write in: git obeys what is there (settings, hooks, a "commondir" file pointing
// somewhere else) the next time you run it outside. So it gets a copy. Only the object store is the real one; it holds
// data named by its own hash. When the task ends, the branches and tags it made or moved are read out of the copy as
// plain hashes, and git sets them in the real repository, which refuses any that changed meanwhile.
import { appendFileSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CairnError } from './errors.js';
import { git } from './git.js';

const HASH = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const COPIED = new Set(['refs', 'info']);
const NOT_LENT = new Set(['logs', 'worktrees']);

/** A plain file's text. Never follows a link, which a task could have left there. */
function text(path: string): string {
  return lstatSync(path, { throwIfNoEntry: false })?.isFile() ? readFileSync(path, 'utf8') : '';
}

/** Branches and tags in a git folder, read without running git on it. */
function refs(gitDir: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const line of text(join(gitDir, 'packed-refs')).split('\n')) {
    const [hash, name] = line.split(' ');
    if (hash && name && HASH.test(hash)) found.set(name, hash);
  }
  const walk = (name: string): void => {
    const path = join(gitDir, name);
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (st?.isDirectory()) for (const f of readdirSync(path)) walk(`${name}/${f}`);
    else if (HASH.test(text(path).trim())) found.set(name, text(path).trim());
  };
  walk('refs/heads');
  walk('refs/tags');
  return new Map([...found].filter(([name]) => /^refs\/(heads|tags)\//.test(name)));
}

export interface LentGit {
  /** bubblewrap arguments that put the copy where .git was. */
  args: string[];
  /** Bring over what the task committed. Returns what to tell the person. */
  finish(): string[];
}

export function lendGit(project: string): LentGit {
  const real = join(project, '.git');
  if (!lstatSync(real, { throwIfNoEntry: false })?.isDirectory() || !existsSync(join(real, 'objects'))) {
    throw new CairnError('no-git', 'This task may commit, but the project folder is not the top of a git repository.');
  }
  const copy = realpathSync(mkdtempSync(join(tmpdir(), 'cairn-git-')));
  const args = ['--bind', copy, real];
  for (const name of readdirSync(real)) {
    const from = join(real, name);
    const st = lstatSync(from);
    if (NOT_LENT.has(name) || name.endsWith('.lock')) continue;
    if (st.isFile()) copyFileSync(from, join(copy, name));
    else if (COPIED.has(name)) cpSync(from, join(copy, name), { recursive: true });
    else if (st.isDirectory()) {
      mkdirSync(join(copy, name));
      args.push(name === 'objects' ? '--bind' : '--ro-bind', from, join(real, name));
    }
  }
  // Tidying up would remove objects that only the real repository still points at.
  appendFileSync(join(copy, 'config'), '\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n');
  const before = refs(copy);
  const headBefore = text(join(copy, 'HEAD')).trim();

  const finish = (): string[] => {
    const say: string[] = [];
    try {
      const head = text(join(copy, 'HEAD')).trim();
      const moved = [...refs(copy)].filter(([name, hash]) => before.get(name) !== hash).map(([name, hash]) => ({ name, hash, old: before.get(name), head: headBefore === `ref: ${name}` }));
      if (HASH.test(headBefore) && HASH.test(head) && head !== headBefore) moved.push({ name: 'HEAD', hash: head, old: headBefore, head: true });
      for (const r of moved) {
        const label = r.name.replace(/^refs\/(heads|tags)\//, '');
        const set = git(project, ['update-ref', '--no-deref', '-m', 'commit by a cairn task', r.name, r.hash, r.old ?? '0'.repeat(r.hash.length)]);
        if (!set) {
          say.push(`The task's change to ${label} (${r.hash}) was not brought over, because ${label} changed while it ran, or git refused it.`);
          continue;
        }
        say.push(`This task set ${label} to ${r.hash.slice(0, 12)}.`);
        // Your list of staged files follows, keeping anything you staged yourself.
        if (r.head && !git(project, r.old ? ['read-tree', '-i', '-m', r.old, r.hash] : ['read-tree', r.hash])) say.push('What you had staged overlaps with that commit, so it was left as it was. "git reset" brings it up to date.');
      }
      if (head !== headBefore && !HASH.test(head)) say.push('The task also switched branch. Yours was left where it was.');
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
    return say;
  };
  return { args, finish };
}
