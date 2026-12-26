// "cairn scan": look for the values in the store everywhere they should not be. Cairn has the real values, so it looks
// for exactly those, in every form the redactor knows, instead of guessing what a secret looks like.
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { HistoryUnreadable, historyObjects, pushedObjects, repositoryRoot, treeChanges, MAX_BLOB } from './git.js';
import { formsOf, partsOf } from './redact.js';

export interface Hit {
  name: string;
  /** Where it is, from the top of the repository. For history, what the file was called, or "a commit message". */
  path: string;
  /** The line it starts on. */
  line?: number;
}
export interface HistoryHit extends Hit {
  /** Whether a remote branch this clone knows of has it. */
  pushed: boolean;
}

const MIN_WHOLE = 8;
const MIN_PART = 16;
const WORD = /^(?:[a-z]+|[A-Z]+|[A-Z][a-z]+|\d+)$/;
const EMAIL = /^[^\s@:/]+@[^\s@:/]+\.[A-Za-z]+$/;
const OPEN_URL = /^[a-z][a-z0-9+.-]*:\/\/[^@?#\s]*$/i;
const ADDRESS = /^[a-z][a-z0-9+.-]*:\/\//i;

/**
 * Whether finding this text somewhere means anything. "production", "us-east-1" or "localhost:3000" can be the value of
 * a variable and also be all over the code; a match on those would be a false alarm.
 */
export function tellsApart(text: string, min = MIN_WHOLE): boolean {
  if (text.length < min || EMAIL.test(text)) return false;
  if (OPEN_URL.test(text)) return piecesOf(text).some(unguessable); // a webhook address has its secret in the path
  return text.length >= 24 || !text.split(/[^A-Za-z0-9]+/).every((w) => w === '' || WORD.test(w));
}

/**
 * Whether nobody could find this by guessing. Anything running as you can ask the unlocked process to check a commit,
 * so it answers only about these: otherwise a file full of guesses would tell the asker which one is right.
 */
export function unguessable(text: string): boolean {
  // Anything with parts, such as an address or a list of settings, could be a weak password beside public details.
  if (!/^[^\s:;=&@,"'<>(){}|]{16,}={0,2}$/.test(text)) return false;
  // Random text keeps switching between capitals, small letters and digits. Words and dates do not.
  const kinds = [...text].flatMap((c) => (/[a-z]/.test(c) ? 'a' : /[A-Z]/.test(c) ? 'A' : /\d/.test(c) ? '0' : []));
  return new Set(text).size >= 10 && kinds.filter((k, i) => i > 0 && k !== kinds[i - 1]).length >= 6;
}

/** What is secret inside an address: the password, or a token in the path or after the "?". As written, and as used. */
function piecesOf(value: string): string[] {
  if (!ADDRESS.test(value)) return [];
  const password = /^[a-z][a-z0-9+.-]*:\/\/[^:@/\s]*:([^@/\s]+)@/i.exec(value)?.[1];
  const tokens = value.replace(/^[^/]*\/\/[^/?#]*/, '').split(/[/?#&=]/).filter(unguessable);
  return [...(password ? [password] : []), ...tokens].flatMap((written) => {
    try {
      return [written, decodeURIComponent(written)];
    } catch {
      return [written];
    }
  });
}

export interface Finder {
  /** Each secret that is in these bytes, and where the first copy starts. */
  find(bytes: Buffer): Map<string, number>;
  /** Names that are not looked for, because their value is too short, too ordinary or (if asked) too easy to guess. */
  readonly left: string[];
  /** How many are looked for. */
  readonly count: number;
}

/** Looks for many texts at once, reading few of the bytes (Wu and Manber's method). */
export function createFinder(secrets: Record<string, string>, opts: { unguessableOnly?: boolean } = {}): Finder {
  const wanted = new Map<string, { bytes: Buffer; names: Set<string> }>();
  const left: string[] = [];
  const allowed = (s: string): boolean => !opts.unguessableOnly || unguessable(s);
  for (const [name, value] of Object.entries(secrets)) {
    const texts = [value, ...piecesOf(value)].filter((t) => tellsApart(t));
    texts.push(...partsOf(value).filter((t) => tellsApart(t, MIN_PART)));
    const used = texts.filter(allowed);
    if (!used.length) left.push(name);
    for (const text of used) {
      // Windows tools often write UTF-16.
      for (const bytes of [...formsOf(text).map((f) => Buffer.from(f, 'utf8')), Buffer.from(text, 'utf16le')]) {
        const key = bytes.toString('latin1');
        const entry = wanted.get(key) ?? { bytes, names: new Set<string>() };
        entry.names.add(name);
        wanted.set(key, entry);
      }
    }
  }
  const all = [...wanted.values()];
  const count = Object.keys(secrets).length - left.length;
  const size = Math.min(255, ...all.map((w) => w.bytes.length));
  // For the two bytes at the end of the window: how far on the next possible match could end, and what could end here.
  const jump = new Uint8Array(65536).fill(Math.max(1, size - 1));
  const ending = new Map<number, typeof all>();
  for (const w of all) {
    for (let i = 0; i + 1 < size; i++) {
      const pair = ((w.bytes[i] as number) << 8) | (w.bytes[i + 1] as number);
      jump[pair] = Math.min(jump[pair] as number, size - 2 - i);
      if (i + 2 === size) ending.set(pair, [...(ending.get(pair) ?? []), w]);
    }
  }
  return {
    left,
    count,
    find(bytes) {
      const out = new Map<string, number>();
      if (!all.length) return out;
      for (let at = size - 1; at < bytes.length; ) {
        const pair = ((bytes[at - 1] as number) << 8) | (bytes[at] as number);
        const step = jump[pair] as number;
        if (step) {
          at += step;
          continue;
        }
        const start = at - size + 1;
        for (const w of ending.get(pair) ?? []) {
          if (bytes.compare(w.bytes, 0, w.bytes.length, start, Math.min(bytes.length, start + w.bytes.length)) !== 0) continue;
          for (const name of w.names) if (!out.has(name)) out.set(name, start);
        }
        at++;
      }
      return out;
    },
  };
}

function lineAt(bytes: Buffer, at: number): number | undefined {
  if (bytes.subarray(0, 8000).includes(0)) return undefined; // not text
  let line = 1;
  for (let i = bytes.indexOf(10); i !== -1 && i < at; i = bytes.indexOf(10, i + 1)) line++;
  return line;
}

function hitsIn(finder: Finder, bytes: Buffer, path: string): Hit[] {
  return [...finder.find(bytes)].map(([name, at]) => {
    const line = lineAt(bytes, at);
    return { name, path, ...(line === undefined ? {} : { line }) };
  });
}

export interface ScanResult {
  /** In files as they are now, ignored ones included. */
  files: Hit[];
  /** In commits, on any branch, tag or stash, and in ones since replaced that git still keeps. */
  history: HistoryHit[];
  left: string[];
  lookedFor: number;
  filesRead: number;
  /** Null if this is not a git repository. */
  versionsRead: number | null;
  /** Why the answer is not the whole answer. Empty if it is. */
  gaps: string[];
}

const SKIP = new Set(['.git', 'node_modules']);

function* walk(dir: string, unread: string[]): Generator<{ path: string; size: number }> {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    unread.push(dir);
    return;
  }
  for (const name of names) {
    if (SKIP.has(name)) continue;
    const path = join(dir, name);
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (st?.isDirectory()) yield* walk(path, unread);
    else if (st?.isFile()) yield { path, size: st.size };
  }
}

/** Look through every file in the project (the whole repository, if it is in one) and everything git remembers. */
export function scanProject(dir: string, secrets: Record<string, string>): ScanResult {
  const finder = createFinder(secrets);
  const root = repositoryRoot(dir);
  const top = root ?? dir;
  const unread: string[] = [];
  const large: string[] = [];
  const r: ScanResult = { files: [], history: [], left: finder.left, lookedFor: finder.count, filesRead: 0, versionsRead: root ? 0 : null, gaps: [] };
  for (const { path, size } of walk(top, unread)) {
    if (size > MAX_BLOB) {
      large.push(relative(top, path));
      continue;
    }
    try {
      r.files.push(...hitsIn(finder, readFileSync(path), relative(top, path)));
      r.filesRead++;
    } catch {
      unread.push(path);
    }
  }
  const some = (paths: string[]): string => `${paths.slice(0, 3).join(', ')}${paths.length > 3 ? ` and ${paths.length - 3} more` : ''}`;
  if (unread.length) r.gaps.push(`could not be read: ${some(unread.map((p) => relative(top, p) || '.'))}`);
  if (large.length) r.gaps.push(`over ${MAX_BLOB >> 20} MB, so not read: ${some(large)}`);
  if (!root) return r;

  const seen = new Set<string>();
  const ids = new Map<HistoryHit, string>();
  try {
    const history = historyObjects(root);
    if (history.shallow) r.gaps.push('this is a shallow clone, so older commits are not here');
    if (history.large) r.gaps.push(`${history.large} version${history.large === 1 ? '' : 's'} in git over ${MAX_BLOB >> 20} MB not read`);
    for (const { id, path, bytes } of history.read()) {
      r.versionsRead = (r.versionsRead ?? 0) + 1;
      for (const [name] of finder.find(bytes)) {
        if (seen.has(`${name}\0${path}`)) {
          const same = r.history.find((h) => h.name === name && h.path === path);
          if (same) ids.set(same, `${ids.get(same)} ${id}`);
          continue;
        }
        seen.add(`${name}\0${path}`);
        const hit = { name, path, pushed: false };
        r.history.push(hit);
        ids.set(hit, id);
      }
    }
    if (r.history.length) {
      const pushed = pushedObjects(root);
      for (const [hit, those] of ids) hit.pushed = those.split(' ').some((id) => pushed.has(id));
    }
  } catch (e) {
    if (!(e instanceof HistoryUnreadable)) throw e;
    r.gaps.push('git history could not be read in full');
  }
  return r;
}

export interface CommitCheck {
  hits: Hit[];
  /** How many secrets were not looked for. */
  left: number;
  /** Files too large to read. */
  large: string[];
}

/** Look at what a commit of `tree` would add or change. Throws HistoryUnreadable if git cannot say. */
export function scanCommit(root: string, tree: string, secrets: Record<string, string>, opts: { unguessableOnly?: boolean } = {}): CommitCheck {
  const finder = createFinder(secrets, opts);
  const { files, large } = treeChanges(root, tree);
  const hits: Hit[] = [];
  for (const { paths, bytes } of files) for (const path of paths) hits.push(...hitsIn(finder, bytes, path));
  return { hits, left: finder.left.length, large };
}
