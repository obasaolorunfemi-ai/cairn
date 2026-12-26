import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import type { Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { agentProcess, agentStatus, checkViaAgent, DEFAULT_HOURS, lockAgent, runViaAgent, startAgent } from './agent.js';
import { diagnose } from './doctor.js';
import { CairnError } from './errors.js';
import { KeyFile, memoryIdentityStore, MIN_PASSPHRASE } from './identity.js';
import { HistoryUnreadable, hooksFolder, repositoryRoot, stagedTree } from './git.js';
import { ttyInput, type SecretInput } from './input.js';
import { LeakLog, visible } from './leaks.js';
import { lintManifest, loadManifest, manifestHash, parseManifest } from './manifest.js';
import { describeMembers, formatMemberKey, keyFingerprint, memberKeyOf, parseMemberKey, type MemberKey } from './members.js';
import { ttyPresence, type Presence } from './presence.js';
import { runTask } from './run.js';
import { socketsExposed } from './sandbox.js';
import { scanCommit, scanProject, type CommitCheck, type Hit } from './scan.js';
import {
  acceptOlderStore,
  addMember,
  approveMembers,
  initStore,
  inspectStore,
  openStore,
  readMembers,
  removeMember,
  secretNames,
  setSecret,
  storeSource,
  unsetSecret,
  MEMBERS_FILE,
  STORE_FILE,
  type StoreContext,
} from './store.js';
import { approvalKey, FileTrustStore, trustHome } from './trust.js';

const HELP = `cairn: run tasks with secrets, without displaying them

Set up
  cairn init <your-name>              create a store here, with you as its only member
  cairn set <NAME>                    save a value (typed at a hidden prompt)
                                        --multiline to paste several lines, such as a PEM key
                                        --file <path> to copy it from a file
  cairn unset <NAME>                  delete a value
  cairn list                          the names in the store (never the values)

Use
  cairn check [cairn.json]            say whether the manifest is valid and safe
  cairn allow [cairn.json]            approve the manifest as it is now (needs a person at a terminal)
  cairn run <task>                    run a task with its secrets
  cairn unlock [--hours N]            enter your passphrase once; approved tasks then run without it, sandboxed (8 hours)
               [--no-sandbox]         run those tasks with no sandbox
  cairn lock                          end that now
  cairn accept-older                  use a store older than the last one used here (needs a person)
  cairn doctor                        look for plaintext .env files and missing protections

Leaks
  cairn scan                          look for your secrets in this project's files and all its git history
  cairn scan --commit                 look only at what is about to be committed; fails if a secret is there
  cairn scan --before-commits         have git do that before every commit here
  cairn leaked <NAME>                 mark a value as leaked: Cairn reminds you until you save a new one
  cairn leaked <NAME> --dismiss       stop reminding you about the value it has now

Team
  cairn whoami                        your member key, to send to a member
  cairn members                       who can read the store
  cairn members add <name> <key|file> give someone access, with their member key (needs a person)
  cairn members remove <name>         take access away (needs a person)
  cairn members approve               accept the list as it is now, after a teammate changed it (needs a person)
`;

export interface CliDeps {
  cwd: string;
  /** Where the key, the approvals and the unlock socket live. */
  home: string;
  presence: Presence;
  /** Hidden prompts: the passphrase and secret values. */
  input: SecretInput;
  /** scrypt work factor for a new key. */
  logN: number | undefined;
  /** Start the background process that holds an unlocked key. */
  unlock: (identity: string, ttlMs: number, unconfined: boolean) => Promise<void>;
  /** Where a task's own output goes. */
  stdout: Writable;
  stderr: Writable;
}

type Io = { out: (s: string) => void; err: (s: string) => void };

const BIN = fileURLToPath(new URL('../bin/cairn.mjs', import.meta.url));

function defaultDeps(overrides: Partial<CliDeps>): CliDeps {
  const home = overrides.home ?? trustHome();
  return {
    cwd: process.cwd(),
    home,
    presence: ttyPresence(),
    input: ttyInput(),
    logN: undefined,
    unlock: (identity, ttlMs, unconfined) => startAgent({ identity, home, ttlMs, taskEnv: process.env, unconfined }, BIN),
    stdout: process.stdout,
    stderr: process.stderr,
    ...overrides,
  };
}

const usage = (line: string): CairnError => new CairnError('usage', `Usage: ${line}`);

/** A member key as pasted, or the path of a file holding one. */
function memberKeyFrom(d: CliDeps, given: string): MemberKey {
  if (given.startsWith('age1')) return parseMemberKey(given);
  let text: string;
  try {
    text = readFileSync(resolve(d.cwd, given), 'utf8');
  } catch {
    throw new CairnError('bad-member-key', 'That is neither a member key nor a file holding one.');
  }
  return parseMemberKey(text);
}

/** A value from a file, exactly as it is. */
function readValueFile(path: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(path));
  } catch {
    throw new CairnError('bad-value-file', 'That file cannot be read, or is not text. Nothing was saved.');
  }
}

const keyFile = (d: CliDeps): KeyFile => new KeyFile(d.home, d.logN);

async function unlockKey(d: CliDeps, prompt = 'Passphrase'): Promise<string> {
  const keys = keyFile(d);
  if (!keys.exists()) keys.unlock(''); // throws "you have no key yet" before asking for a passphrase
  return keys.unlock(await d.input.read(prompt));
}

async function keyOrNew(d: CliDeps, io: Io): Promise<string> {
  const keys = keyFile(d);
  if (keys.exists()) return unlockKey(d);
  io.err(`You have no key yet. Choose a passphrase of ${MIN_PASSPHRASE} characters or more; it cannot be recovered.\n`);
  const first = await d.input.read('New passphrase');
  if (first.length >= MIN_PASSPHRASE && (await d.input.read('The same passphrase again')) !== first) {
    throw new CairnError('mismatch', 'The two did not match. Nothing was created.');
  }
  const { identity } = keys.create(first);
  io.err(`Made your key at ${keys.file}. Back it up: without it and the passphrase you cannot read any store.\n`);
  return identity;
}

/** The store as this person: their unlocked key, and approvals signed with it. */
const context = (d: CliDeps, identity: string): StoreContext => ({
  dir: d.cwd,
  warn: (message) => void d.stderr.write(`[cairn] ${message}\n`),
  identity: memoryIdentityStore(identity),
  trust: new FileTrustStore(d.home, approvalKey(identity)),
  leaks: new LeakLog(d.home, identity),
});

const MAX_SHOWN = 20;

function showHits(io: Io, hits: Hit[]): void {
  for (const h of hits.slice(0, MAX_SHOWN)) io.out(`    ${h.name}  ${visible(h.path)}${h.line === undefined ? '' : `:${h.line}`}\n`);
  if (hits.length > MAX_SHOWN) io.out(`    and ${hits.length - MAX_SHOWN} more\n`);
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

async function scan(d: CliDeps, io: Io): Promise<number> {
  readMembers(d.cwd);
  const ctx = context(d, await unlockKey(d));
  const secrets = openStore(ctx);
  const r = scanProject(realpathSync(d.cwd), secrets);
  const toReplace = new Set<string>();
  for (const h of r.history) {
    const where = `in git history as ${h.path}, ${h.pushed ? 'and pushed' : 'not seen pushed'}`;
    if (!ctx.leaks?.found(h.name, secrets[h.name] as string, where)) continue;
    toReplace.add(h.name);
  }
  if (r.files.length) {
    io.out('✗ In plaintext in files here now:\n');
    showHits(io, r.files);
    io.out('  Delete each copy, or have the program take it from its environment through "cairn run".\n');
  }
  const pushed = r.history.filter((h) => h.pushed);
  const local = r.history.filter((h) => !h.pushed);
  if (pushed.length) {
    io.out('✗ In git history, and on a remote branch:\n');
    showHits(io, pushed);
  }
  if (local.length) {
    io.out('✗ In git history here. No remote branch this copy knows of has it:\n');
    showHits(io, local);
  }
  if (toReplace.size) {
    io.out(`  Deleting the file does not take it out of history. Cancel ${toReplace.size === 1 ? 'this key' : 'these keys'} at the provider, then save the new value:\n`);
    for (const name of [...toReplace].sort()) io.out(`    cairn set ${name}\n`);
    io.out('  Cairn will remind you until you do. ("cairn leaked <NAME> --dismiss" if one does not need it.)\n');
  } else if (r.history.length) io.out('  You have said these do not need replacing.\n');
  const looked = `${plural(r.lookedFor, 'secret')} looked for in ${plural(r.filesRead, 'file')}${r.versionsRead === null ? '; there is no git history here' : ` and ${plural(r.versionsRead, 'past version')} and message${r.versionsRead === 1 ? '' : 's'} in git`}`;
  const clean = !r.files.length && !r.history.length;
  io.out(`${clean && !r.gaps.length && r.lookedFor ? '✓ Nothing found' : 'Done'}: ${looked}.\n`);
  for (const gap of r.gaps) io.out(`! Not the whole answer: ${visible(gap)}.\n`);
  if (r.left.length) io.out(`! Not looked for, because the value is too short or too ordinary to tell apart: ${r.left.sort().join(', ')}.\n`);
  io.out('  Folders named node_modules are skipped. This cannot see a key used elsewhere: check for that at its provider.\n');
  if (!clean) return 1;
  return r.gaps.length ? 2 : 0;
}

async function checkCommit(d: CliDeps, io: Io): Promise<number> {
  const dir = realpathSync(d.cwd);
  const root = repositoryRoot(dir);
  if (!root) throw new CairnError('no-repository', 'There is no git repository here.');
  readMembers(dir);
  let result: CommitCheck | null;
  try {
    const tree = stagedTree(root);
    result = await checkViaAgent(d.home, dir, tree, d.stderr);
    if (!result) {
      let identity: string;
      try {
        identity = await unlockKey(d, 'Cairn is checking this commit for secrets. Passphrase');
      } catch (e) {
        if (e instanceof CairnError && e.code === 'no-human') throw new CairnError('locked', 'Cairn is locked, so this commit was not checked for secrets. Run "cairn unlock" in your own terminal, then commit again.');
        throw e;
      }
      result = scanCommit(root, tree, openStore(context(d, identity)));
    }
  } catch (e) {
    if (e instanceof HistoryUnreadable) throw new CairnError('unreadable', 'Git could not say what is in this commit, so it was not checked.');
    throw e;
  }
  if (result.hits.length) {
    io.out('✗ Not committed: a secret from the store is in these files.\n');
    showHits(io, result.hits);
    io.out('  Take it out, "git add" the file again, and commit.\n');
    return 1;
  }
  if (result.large.length) io.err(`[cairn] Too large to check for secrets: ${result.large.map(visible).join(', ')}.\n`);
  if (result.left) io.err(`[cairn] No secrets found in this commit. ${plural(result.left, 'value was', 'values were')} not looked for (too short, too ordinary, or while unlocked too easy to guess). "cairn scan" looks for more.\n`);
  return 0;
}

const quote = (s: string): string => `'${s.replace(/'/g, "'\\''")}'`;

function installHook(d: CliDeps, io: Io): number {
  const dir = realpathSync(d.cwd);
  const root = repositoryRoot(dir);
  if (!root) throw new CairnError('no-repository', 'There is no git repository here.');
  readMembers(dir);
  const line = `(cd ${quote(relative(realpathSync(root), dir) || '.')} && cairn scan --commit) || exit 1`;
  const folder = hooksFolder(root);
  const file = folder && join(folder, 'pre-commit');
  const there = file && existsSync(file) ? readFileSync(file, 'utf8') : null;
  if (there?.includes(line)) {
    io.out('It is already set up: git checks every commit here.\n');
    return 0;
  }
  if (!file || there !== null) {
    io.out(`${file ? 'This repository already has a pre-commit hook' : 'This repository keeps its hooks in a folder of its own'}, so nothing was changed. Add this line to its pre-commit hook:\n\n${line}\n`);
    return 1;
  }
  mkdirSync(folder as string, { recursive: true });
  writeFileSync(file, `#!/bin/sh\n# Stops a commit that has a secret from the Cairn store in it. Delete this file to turn it off.\n${line}\n`, { mode: 0o755, flag: 'wx' });
  io.out('✓ git will now check every commit made in this copy of the repository, and stop one that has a secret in it.\n');
  io.out('  Keep Cairn unlocked, or it asks for your passphrase each time. Git does not share hooks: each teammate runs this once.\n');
  return 0;
}

export async function main(
  args: string[],
  io: Io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) },
  overrides: Partial<CliDeps> = {},
): Promise<number> {
  const [cmd, ...rest] = args;
  const [arg] = rest;
  try {
    if (cmd === '__agent') return await agentProcess(); // started by "unlock"
    const d = defaultDeps(overrides);
    switch (cmd) {
      case 'check': {
        const manifest = parseManifest(readFileSync(resolve(d.cwd, arg ?? 'cairn.json'), 'utf8'));
        const problems = lintManifest(manifest);
        for (const p of problems) io.err(`✗ ${p.message}\n`);
        if (problems.length) return 1;
        io.out(`✓ ${Object.keys(manifest.tasks).length} task(s), fingerprint ${manifestHash(manifest).slice(0, 12)}\n`);
        return 0;
      }
      case 'allow': {
        const path = resolve(d.cwd, arg ?? 'cairn.json');
        const { manifest, hash } = loadManifest(readFileSync(path, 'utf8'));
        const lines = Object.entries(manifest.tasks).map(([n, t]) => {
          const extra = (['read', 'write', 'env'] as const).flatMap((k) => (t.sandbox?.[k]?.length ? [`${k === 'env' ? 'is passed' : `may ${k}`} ${t.sandbox[k].map(visible).join(', ')}`] : []));
          if (t.sandbox?.commit) extra.push('may commit to git');
          if (t.sandbox?.sockets) extra.push("may use Unix sockets, including other programs'");
          return `  ${visible(n)}: ${t.argv.map(visible).join(' ')}   [secrets: ${t.env.join(', ') || 'none'}]${extra.length ? `\n      beyond the sandbox: ${extra.join('; ')}` : ''}`;
        });
        io.out(`${path}\n${lines.join('\n')}\n`);
        const keys = keyFile(d);
        if (!keys.exists()) keys.unlock('');
        const passphrase = await d.input.read('Passphrase to approve this (Enter to cancel)');
        if (!passphrase) {
          io.err('Not approved.\n');
          return 1;
        }
        context(d, keys.unlock(passphrase)).trust.allow(path, hash);
        io.out(`✓ approved (${hash.slice(0, 12)}). Any change to the manifest will need approving again.\n`);
        return 0;
      }
      case 'doctor': {
        const findings = diagnose(d.cwd, { trustHome: d.home });
        for (const f of findings) io.out(`${f.level === 'ok' ? '✓' : f.level === 'warn' ? '!' : '✗'} ${f.message}\n`);
        return findings.some((f) => f.level === 'fail') ? 1 : 0;
      }
      case 'init': {
        if (!arg || rest.length > 1) throw usage('cairn init <your-name>');
        if (existsSync(join(d.cwd, STORE_FILE)) || existsSync(join(d.cwd, MEMBERS_FILE))) throw new CairnError('store-exists', 'There is already a store here; it was left alone.');
        const key = initStore(context(d, await keyOrNew(d, io)), arg);
        io.out(`✓ store created. Your key fingerprint is ${keyFingerprint(key)}.\n`);
        io.out('  Commit cairn.secrets.age and cairn.members.json. Next: cairn set <NAME>\n');
        return 0;
      }
      case 'set': {
        const how = 'cairn set <NAME> [--multiline | --file <path>]';
        if (!arg || arg.startsWith('-')) throw usage(how);
        const [, flag, path] = rest;
        const lines = flag === '--multiline' && rest.length === 2;
        const fromFile = flag === '--file' && rest.length === 3;
        if ((flag === '--file' || flag === '--multiline') && !lines && !fromFile) throw usage(how);
        if ((rest.length > 1 && !lines && !fromFile) || arg.includes('=')) {
          throw new CairnError(
            'value-on-command-line',
            'Do not put the value on the command line: it is now in your shell history, so treat it as exposed. Run "cairn set <NAME>" and type it at the prompt.',
          );
        }
        readMembers(d.cwd); // no store: say so before asking for anything
        const ctx = context(d, await unlockKey(d));
        const replacing = ctx.leaks?.replace(arg);
        secretNames(ctx); // fail before asking for a value that could not be saved
        if (fromFile) {
          setSecret(ctx, arg, readValueFile(resolve(d.cwd, path as string)));
          replacing?.done();
          openStore(ctx); // says so if the new value has leaked too
          io.out(`✓ ${arg} saved from the file. That file is still there in plaintext: delete it, or move it somewhere safe.\n`);
          return 0;
        }
        setSecret(ctx, arg, await (lines ? d.input.read(`Value for ${arg} (hidden; paste it, then press Enter and Ctrl-D)`, { lines }) : d.input.read(`Value for ${arg} (hidden)`)));
        io.out(`✓ ${arg} saved.\n`);
        replacing?.done();
        openStore(ctx);
        return 0;
      }
      case 'unset': {
        if (!arg || rest.length > 1) throw usage('cairn unset <NAME>');
        readMembers(d.cwd);
        const ctx = context(d, await unlockKey(d));
        const removed = unsetSecret(ctx, arg);
        openStore(ctx); // so that "doctor" stops asking for it to be replaced
        io.out(removed ? `✓ ${arg} deleted from the store. If it may have leaked, rotate it at its provider.\n` : 'There is no secret with that name.\n');
        return 0;
      }
      case 'list': {
        readMembers(d.cwd);
        const { secrets, savedBy, savedAt } = inspectStore(context(d, await unlockKey(d)));
        const names = Object.keys(secrets).sort();
        io.out(names.length ? `${names.join('\n')}\n` : 'The store is empty.\n');
        io.err(`Last saved by ${savedBy}, ${new Date(savedAt).toLocaleString()}.\n`);
        return 0;
      }
      case 'scan': {
        if (rest.length > 1 || (arg !== undefined && arg !== '--commit' && arg !== '--before-commits')) throw usage('cairn scan [--commit | --before-commits]');
        return arg === '--commit' ? await checkCommit(d, io) : arg === '--before-commits' ? installHook(d, io) : await scan(d, io);
      }
      case 'leaked': {
        const dismiss = rest[1] === '--dismiss';
        if (!arg || arg.startsWith('-') || rest.length > (dismiss ? 2 : 1)) throw usage('cairn leaked <NAME> [--dismiss]');
        readMembers(d.cwd);
        const ctx = context(d, await unlockKey(d));
        ctx.leaks?.replace(arg);
        const secrets = openStore(ctx);
        if (!Object.hasOwn(secrets, arg)) throw new CairnError('no-such-secret', 'There is no secret with that name.');
        const value = secrets[arg] as string;
        if (dismiss) {
          ctx.leaks?.dismiss(arg, value);
          io.out(`✓ Cairn will not ask you to replace the value ${arg} has now.\n`);
        } else {
          ctx.leaks?.mark(arg, value);
          io.out(`✓ ${arg} is marked as leaked. Cancel it at its provider, then run "cairn set ${arg}". Cairn reminds you, on this computer, until you do.\n`);
        }
        return 0;
      }
      case 'accept-older': {
        if (rest.length) throw usage('cairn accept-older');
        readMembers(d.cwd);
        const { savedBy, savedAt } = await acceptOlderStore(context(d, await unlockKey(d)), d.presence);
        io.out(`✓ using the store ${savedBy} saved, ${new Date(savedAt).toLocaleString()}.\n`);
        return 0;
      }
      case 'whoami': {
        const key = memberKeyOf(await keyOrNew(d, io));
        io.out(`${formatMemberKey(key)}\n`);
        io.err(`Fingerprint ${keyFingerprint(key)}. Whoever adds you should confirm it with you.\n`);
        return 0;
      }
      case 'members': {
        const [sub, name, given] = rest;
        if (sub === undefined) {
          io.out(`${describeMembers(readMembers(d.cwd))}\n`);
          return 0;
        }
        const known = (sub === 'add' && rest.length === 3) || (sub === 'remove' && rest.length === 2) || (sub === 'approve' && rest.length === 1);
        if (!known) throw usage('cairn members [add <name> <member-key|file> | remove <name> | approve]');
        readMembers(d.cwd);
        const ctx = context(d, await unlockKey(d));
        if (sub === 'add') {
          await addMember(ctx, d.presence, { name: name as string, ...memberKeyFrom(d, given as string) });
          io.out(`✓ ${name} added. Commit the two cairn files so they can read the store.\n`);
        } else if (sub === 'remove') {
          const { rotate } = await removeMember(ctx, d.presence, name as string);
          io.out(`✓ ${name} removed from the store.\n`);
          if (rotate.length) io.out(`! They can still open older copies. Rotate these at their providers: ${rotate.join(', ')}\n`);
        } else {
          await approveMembers(ctx, d.presence);
          io.out('✓ member list approved.\n');
        }
        return 0;
      }
      case 'unlock': {
        let hours = DEFAULT_HOURS;
        let unconfined = false;
        const bad = usage('cairn unlock [--hours N] [--no-sandbox]   (N up to 24)');
        for (let i = 0; i < rest.length; i++) {
          if (rest[i] === '--no-sandbox') unconfined = true;
          else if (rest[i] === '--hours') hours = Number(rest[++i]);
          else throw bad;
        }
        if (!(hours > 0 && hours <= 24)) throw bad;
        const already = await agentStatus(d.home);
        if (already) {
          const how = already.confined ? 'sandboxed' : 'with NO sandbox';
          io.out(`Already unlocked until ${new Date(already.until).toLocaleTimeString()}, tasks ${how}. "cairn lock" ends it.\n`);
          return 0;
        }
        await d.unlock(await unlockKey(d), Math.round(hours * 3_600_000), unconfined);
        io.out(`✓ unlocked until ${new Date(Date.now() + hours * 3_600_000).toLocaleTimeString()}. Approved tasks run without your passphrase until then. "cairn lock" ends it.\n`);
        io.out(
          unconfined
            ? '! No sandbox: a program that can edit your code and ask for a task can do anything you can.\n'
            : '  Those tasks are sandboxed: they can write only in the project and cannot read the rest of your home folder.\n',
        );
        if (!unconfined && socketsExposed()) io.out('! On this processor tasks can reach other programs through abstract sockets, which may include your display. SECURITY.md says more.\n');
        return 0;
      }
      case 'lock': {
        io.out((await lockAgent(d.home)) ? '✓ locked. Tasks it was running were stopped.\n' : 'It was not unlocked.\n');
        return 0;
      }
      case 'run': {
        if (!arg || rest.length > 1) throw usage('cairn run <task>');
        const manifestPath = resolve(d.cwd, 'cairn.json');
        const unlocked = await runViaAgent(d.home, manifestPath, arg, d.stdout, d.stderr);
        if (unlocked !== null) return unlocked;
        let identity: string;
        try {
          identity = await unlockKey(d, 'Passphrase ("cairn unlock" saves typing it each time)');
        } catch (e) {
          if (e instanceof CairnError && e.code === 'no-human') throw new CairnError('locked', 'Cairn is locked. Run "cairn unlock" in your own terminal, then try again.');
          throw e;
        }
        const ctx = context(d, identity);
        return await runTask({ manifestPath, task: arg, source: storeSource(ctx), trust: ctx.trust, stdout: d.stdout, stderr: d.stderr, onPrinted: (printed) => ctx.leaks?.printed(printed, arg) });
      }
      default:
        io.out(HELP);
        return cmd === undefined || cmd === 'help' || cmd === '--help' ? 0 : 1;
    }
  } catch (e) {
    io.err(`${e instanceof CairnError ? e.message : 'Something went wrong.'}\n`);
    return 1;
  }
}
