import { existsSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { loadManifest } from './manifest.js';
import { day, notesFor, reminder, visible } from './leaks.js';
import { STORE_FILE } from './store.js';
import { FileTrustStore, trustHome } from './trust.js';
import { CairnError } from './errors.js';
import { sandboxAdvice } from './sandbox.js';

export interface Finding {
  level: 'ok' | 'warn' | 'fail';
  message: string;
}

const ENV_FILE = /^\.env(\.[\w.-]+)?$/;
const TEMPLATE = /\.(example|sample|template|dist)$/;
const ASSIGNMENT = /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/;

function denyRules(file: string): string[] | null {
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as { permissions?: { deny?: unknown } };
    const deny = parsed.permissions?.deny;
    return Array.isArray(deny) ? deny.filter((d): d is string => typeof d === 'string') : [];
  } catch {
    return null;
  }
}

/**
 * Looks at a project and says what would let a secret be read. It reports names and counts, never values.
 * `home` is where the user-level Claude Code settings live (default: the home directory).
 */
export function diagnose(cwd: string, opts: { home?: string; trustHome?: string } = {}): Finding[] {
  const out: Finding[] = [];
  const home = opts.home ?? homedir();

  // 1. Plaintext env files: the thing an agent, a stolen laptop or an install script reads first.
  let plaintext = 0;
  for (const name of readdirSync(cwd)) {
    if (!ENV_FILE.test(name) || TEMPLATE.test(name)) continue;
    plaintext++;
    let count = 0;
    try {
      count = readFileSync(join(cwd, name), 'utf8').split('\n').filter((l) => ASSIGNMENT.test(l)).length;
    } catch {
      /* unreadable: still report the file */
    }
    out.push({ level: 'warn', message: `${name} holds about ${count} plaintext variable${count === 1 ? '' : 's'}. Move them into Cairn, then delete the file. (Values are not shown.)` });
  }
  if (plaintext === 0) out.push({ level: 'ok', message: 'No plaintext .env files in this folder.' });

  // 2. Agent deny rules. Useful, never sufficient: .claudeignore and .gitignore are not access controls.
  const files = [join(cwd, '.claude', 'settings.json'), join(cwd, '.claude', 'settings.local.json'), join(home, '.claude', 'settings.json')];
  const rules = files.flatMap((f) => (existsSync(f) ? denyRules(f) ?? [] : []));
  if (rules.some((r) => /^Read\(.*\.env/.test(r))) out.push({ level: 'ok', message: 'Claude Code has a deny rule for .env files (extra cover; the real protection is having no plaintext file).' });
  else out.push({ level: 'warn', message: 'No Claude Code deny rule for .env files. Add "Read(./.env*)" under permissions.deny. It is a second layer, not a substitute for removing the file.' });

  // 3. The manifest and whether a person approved it.
  const manifestPath = join(cwd, 'cairn.json');
  if (!existsSync(manifestPath)) {
    out.push({ level: 'warn', message: 'No cairn.json here. Create one to say which tasks get which secrets.' });
  } else {
    try {
      const { hash } = loadManifest(readFileSync(manifestPath, 'utf8'));
      const trusted = new FileTrustStore(opts.trustHome).isTrusted(manifestPath, hash);
      out.push(trusted
        ? { level: 'ok', message: `cairn.json is valid and approved (${hash.slice(0, 12)}). "cairn run" also checks the approval's signature.` }
        : { level: 'warn', message: `cairn.json is valid but not approved (${hash.slice(0, 12)}). Read it, then run "cairn allow" in a terminal.` });
    } catch (e) {
      out.push({ level: 'fail', message: e instanceof CairnError ? e.message : 'cairn.json could not be read.' });
    }
  }

  // 4. Secrets that got out and are still in use, as of the last time the store was opened here.
  const store = join(cwd, STORE_FILE);
  if (existsSync(store)) {
    const notes = notesFor(opts.trustHome ?? trustHome(), realpathSync(store));
    if (!notes) out.push({ level: 'warn', message: 'The record of leaked secrets (leaks.json) could not be read, so there may be some to replace. "cairn scan" looks again.' });
    const recent = Date.now() - 7 * 86_400_000;
    for (const n of notes ?? []) {
      if (n.leaked) out.push({ level: 'fail', message: reminder(n) });
      if (n.printed && Date.parse(n.printed.at) > recent) out.push({ level: 'warn', message: `The task "${visible(n.printed.task)}" printed ${visible(n.name)}, last on ${day(n.printed.at)}. It was hidden. Find what prints it.` });
    }
  }
  const advice = sandboxAdvice();
  if (advice) out.push({ level: 'warn', message: advice });
  return out;
}
