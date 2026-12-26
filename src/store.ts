// The sealed team store: one age file in the repository, readable by each member's own key.
//
//   cairn.secrets.age    the secrets, signed by whoever saved them, encrypted to every member (post-quantum)
//   cairn.members.json   the members' public keys, in the clear
//
// Reading and writing need a member's private key and a member list this machine has approved. A key slipped into the
// list is never encrypted to unnoticed, and a store not signed by an approved member is refused, so someone who can
// write to the repository cannot swap in values of their own.
//
// An older store that a member really did sign is still genuine, so a signature cannot show it was put back. Cairn
// compares it with the newest this machine has used and with the signed stores in git history, and refuses an older one
// until a person accepts it. Limit: someone who rewrites the history you clone can leave the newer ones out.
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { AgeError, decrypt, encrypt } from './age/format.js';
import { CairnError } from './errors.js';
import { fileHistory, HistoryUnreadable } from './git.js';
import { ownKey, type IdentityStore } from './identity.js';
import { checkMembers, describeMembers, memberKeyOf, membersHash, parseMembers, serializeMembers, type Member, type MemberKey, type MemberList } from './members.js';
import type { LeakLog } from './leaks.js';
import type { Presence } from './presence.js';
import { signerId, signingPublicKeys, signMessage, verifyMessage } from './signing.js';
import type { SecretSource } from './source.js';
import type { TrustStore } from './trust.js';

export const STORE_FILE = 'cairn.secrets.age';
export const MEMBERS_FILE = 'cairn.members.json';

export type Secrets = Record<string, string>;

const MAX_VALUE = 100 * 1024;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function checkName(name: string): void {
  // The message does not repeat what was typed: "NAME=value" typed by mistake must not be echoed back.
  if (!ENV_NAME.test(name)) throw new CairnError('bad-name', 'A secret name is letters, digits and underscores, not starting with a digit. Give the name only; Cairn asks for the value.');
}

// What is signed, ahead of the body, so a signature made for anything else is never taken for a store's.
const SIGNED = 'cairn/store/v1\0';
const SAVED_AT = /^\d{4}-\d\d-\d\dT[\d:.]+Z$/;

/**
 * Sign a set of secrets as `identity`, then encrypt to every member. `after` is when the store this replaces was saved:
 * the new one is always dated later, even if that member's clock was ahead of this one.
 */
export function sealStore(secrets: Secrets, identity: string, list: MemberList, after = 0): Buffer {
  for (const name of Object.keys(secrets)) checkName(name);
  const body = JSON.stringify({ project: list.project, savedAt: new Date(Math.max(Date.now(), after + 1)).toISOString(), secrets });
  const { ed, mldsa } = signMessage(identity, Buffer.from(SIGNED + body));
  const file = { version: 2, body, signer: signingPublicKeys(identity).toString('base64'), sig: { ed: ed.toString('base64'), mldsa: mldsa.toString('base64') } };
  return encrypt(Buffer.from(JSON.stringify(file)), list.members.map((m) => m.recipient));
}

export interface StoreContents {
  secrets: Secrets;
  /** The member whose signature is on it, and when they say they saved it. */
  savedBy: string;
  savedAt: string;
}

const refused = (code: string, what: string): CairnError =>
  new CairnError(code, `${what} It may have been replaced, so nothing in it was used. Check the history of ${STORE_FILE}.`);

/**
 * Decrypt a store and check who signed it. `list` decides whose signature counts, so it must be one the person
 * approved: openStore does that, and is what to use for a store in a repository.
 */
export function unsealStore(bytes: Uint8Array, identity: string, list: MemberList): StoreContents {
  let plain: Buffer;
  try {
    plain = decrypt(bytes, [identity]);
  } catch (e) {
    if (e instanceof AgeError && e.code === 'age-no-match') {
      throw new CairnError('not-a-member', 'Your key does not open this store. Ask a member to add you with the output of "cairn whoami".');
    }
    throw e;
  }
  const bad = new CairnError('bad-store', 'The store opened but its contents are not a Cairn store.');
  const parse = (text: string): Record<string, unknown> => {
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      throw bad; // a parser's own message would quote the plaintext
    }
    if (typeof data !== 'object' || data === null || Array.isArray(data)) throw bad;
    return data as Record<string, unknown>;
  };

  const file = parse(plain.toString('utf8'));
  const sig = file.sig as { ed?: unknown; mldsa?: unknown } | undefined;
  if (file.version !== 2 || typeof file.body !== 'string' || typeof file.signer !== 'string' || typeof sig?.ed !== 'string' || typeof sig.mldsa !== 'string') {
    throw refused('unsigned-store', 'The store is not signed.');
  }
  const publicKeys = Buffer.from(file.signer, 'base64');
  const author = list.members.find((m) => m.signer === signerId(publicKeys));
  if (!author) throw refused('unknown-signer', 'The store was signed by a key that is not in the member list.');
  const signature = { ed: Buffer.from(sig.ed, 'base64'), mldsa: Buffer.from(sig.mldsa, 'base64') };
  if (!verifyMessage(publicKeys, Buffer.from(SIGNED + file.body), signature)) throw refused('bad-signature', `The signature on the store, in ${author.name}'s name, is not valid.`);

  const body = parse(file.body);
  if (body.project !== list.project) throw refused('wrong-project', 'The store was saved for a different project.');
  const s = body.secrets;
  if (typeof body.savedAt !== 'string' || !SAVED_AT.test(body.savedAt) || Number.isNaN(Date.parse(body.savedAt)) || typeof s !== 'object' || s === null || Array.isArray(s)) throw bad;
  if (!Object.entries(s).every(([k, v]) => ENV_NAME.test(k) && typeof v === 'string')) throw bad;
  return { secrets: s as Secrets, savedBy: author.name, savedAt: body.savedAt };
}

export interface StoreContext {
  /** The folder holding the store, normally the one with cairn.json. */
  dir: string;
  identity: IdentityStore;
  trust: TrustStore;
  /** Told something a person should know that does not stop the work. */
  warn?: (message: string) => void;
  /** What is remembered about leaked values. With `warn`, opening a store says which of its values to replace. */
  leaks?: LeakLog;
}

const storePath = (dir: string): string => resolve(join(dir, STORE_FILE));
const membersPath = (dir: string): string => resolve(join(dir, MEMBERS_FILE));

function writeAtomic(path: string, data: string | Buffer): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, data);
  renameSync(tmp, path);
}

export function readMembers(dir: string): MemberList {
  if (!existsSync(membersPath(dir))) throw new CairnError('no-store', 'There is no store here. Run "cairn init <your-name>".');
  return parseMembers(readFileSync(membersPath(dir), 'utf8'));
}

export function membersApproved(ctx: StoreContext): boolean {
  return ctx.trust.isTrusted(membersPath(ctx.dir), membersHash(readMembers(ctx.dir)));
}

function myIdentity(ctx: StoreContext): string {
  const identity = ctx.identity.load();
  if (!identity) throw new CairnError('no-identity', 'You have no key yet. Run "cairn whoami" to make one, then ask a member to add you.');
  return identity;
}

const listed = (list: MemberList, key: MemberKey): boolean => list.members.some((m) => m.recipient === key.recipient && m.signer === key.signer);

/** The member list, if it includes you and a person on this machine approved it as it now reads. */
function approvedMembers(ctx: StoreContext): MemberList {
  const list = readMembers(ctx.dir);
  if (!listed(list, memberKeyOf(myIdentity(ctx)))) {
    throw new CairnError('not-a-member', `Your key is not in the member list. It reads:\n${describeMembers(list)}\nAsk a member to add you with the output of "cairn whoami".`);
  }
  if (!ctx.trust.isTrusted(membersPath(ctx.dir), membersHash(list))) {
    throw new CairnError(
      'members-unapproved',
      `The member list has not been approved on this machine, or it changed since it was. It now reads:\n${describeMembers(list)}\nCheck every key with its owner, then run "cairn members approve".`,
    );
  }
  return list;
}

const digestOf = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

type Verdict = { use: true; newest: { at: number; digest: string }; otherBranch?: string } | { use: false; why: string };

/**
 * Whether a genuine store is the latest, going by what this machine remembers and by git history. History is signed
 * stores too, so nobody can add a newer one to it; they can only leave one out.
 */
function judge(ctx: StoreContext, list: MemberList, savedAt: number, digest: string): Verdict {
  try {
    return compare(ctx, list, savedAt, digest);
  } catch (e) {
    if (!(e instanceof HistoryUnreadable)) throw e;
    return { use: false, why: "It may be, but this repository's history could not be read in full, so a newer one could be hidden there." };
  }
}

function some(versions: Iterable<Buffer>, digest: string): boolean {
  for (const bytes of versions) if (digestOf(bytes) === digest) return true;
  return false;
}

function compare(ctx: StoreContext, list: MemberList, savedAt: number, digest: string): Verdict {
  const path = storePath(ctx.dir);
  const record = ctx.trust.storeRecord?.(path) ?? null;
  if (record === 'edited') return { use: false, why: 'The record of the newest store used here has been edited, so this one cannot be checked.' };
  if (record?.newestDigest === digest) return { use: true, newest: { at: record.newest, digest: record.newestDigest } };

  const identity = myIdentity(ctx);
  const history = fileHistory(path);
  const onBranch = `${digest} ${history?.place}`;
  if (record && history && record.using === onBranch) return { use: true, newest: { at: record.newest, digest: record.newestDigest }, otherBranch: onBranch };
  let newestInHistory = 0;
  for (const bytes of history?.past() ?? []) {
    try {
      newestInHistory = Math.max(newestInHistory, Date.parse(unsealStore(bytes, identity, list).savedAt));
    } catch {
      /* from before you or its signer were members, or not a store */
    }
  }
  if (savedAt < newestInHistory) return { use: false, why: `A newer one, saved ${new Date(newestInHistory).toISOString()}, is in this branch's history.` };
  if (!record || savedAt >= record.newest) return { use: true, newest: { at: savedAt, digest } };

  // Older than the newest used here, and that one was never on this branch. If git still has it elsewhere, this is
  // what switching branch looks like. If git has lost it, or this store was never committed here, it is not.
  const committedHere = history && some(history.here(), digest);
  if (committedHere && some(history.anywhere(), record.newestDigest)) {
    return { use: true, newest: { at: record.newest, digest: record.newestDigest }, otherBranch: onBranch };
  }
  return { use: false, why: `The newest used here was saved ${new Date(record.newest).toISOString()}.` };
}

function readStore(ctx: StoreContext, list: MemberList): StoreContents {
  const { contents, digest, verdict } = examine(ctx, list);
  if (!verdict.use) {
    throw new CairnError(
      'older-store',
      `This store is not known to be the latest: ${contents.savedBy} saved it ${contents.savedAt}. ${verdict.why} Someone may have put old values back, so nothing in it was used. ` +
        `Pull the latest ${STORE_FILE}, or run "cairn accept-older" if you meant to go back.`,
    );
  }
  const record = ctx.trust.storeRecord?.(storePath(ctx.dir));
  const was = record && record !== 'edited' ? record.using : '';
  const using = verdict.otherBranch ?? digest;
  if (was !== using) {
    ctx.trust.saveStoreRecord?.(storePath(ctx.dir), { newest: verdict.newest.at, newestDigest: verdict.newest.digest, using });
    if (verdict.otherBranch && !was.startsWith(digest)) ctx.warn?.(`This branch has an older store (saved by ${contents.savedBy}, ${contents.savedAt}) than another branch you have used. Its values may be out of date.`);
  }
  if (ctx.warn) ctx.leaks?.remind(realpathSync(storePath(ctx.dir)), contents.secrets, ctx.warn);
  return contents;
}

function examine(ctx: StoreContext, list: MemberList): { contents: StoreContents; digest: string; verdict: Verdict } {
  if (!existsSync(storePath(ctx.dir))) throw new CairnError('no-store', 'There is no store here. Run "cairn init <your-name>".');
  const bytes = readFileSync(storePath(ctx.dir));
  const contents = unsealStore(bytes, myIdentity(ctx), list);
  const digest = digestOf(bytes);
  return { contents, digest, verdict: judge(ctx, list, Date.parse(contents.savedAt), digest) };
}

/** A person accepts a store that is not the latest. Going back again later to a different one asks again. */
export async function acceptOlderStore(ctx: StoreContext, presence: Presence): Promise<StoreContents> {
  const { contents, digest, verdict } = examine(ctx, approvedMembers(ctx));
  if (verdict.use) return contents; // nothing to accept
  const names = Object.keys(contents.secrets).sort().join(', ') || 'none';
  const ok = await presence.confirm(`${contents.savedBy} saved this store ${contents.savedAt}. ${verdict.why} These may be old values: ${names}.\nUse it anyway?`, digest.slice(0, 8));
  if (!ok) throw new CairnError('not-approved', 'Not accepted; nothing changed.');
  ctx.trust.saveStoreRecord?.(storePath(ctx.dir), { newest: Date.parse(contents.savedAt), newestDigest: digest, using: digest });
  return contents;
}

/** The secrets, and who last saved them. */
export const inspectStore = (ctx: StoreContext): StoreContents => readStore(ctx, approvedMembers(ctx));

export const openStore = (ctx: StoreContext): Secrets => inspectStore(ctx).secrets;

/** Names only. */
export const secretNames = (ctx: StoreContext): string[] => Object.keys(openStore(ctx)).sort();

/** Save, dated after `previous`, the store being replaced. */
function write(ctx: StoreContext, secrets: Secrets, list: MemberList, previous?: StoreContents): void {
  const sealed = sealStore(secrets, myIdentity(ctx), list, previous ? Date.parse(previous.savedAt) : 0);
  writeAtomic(storePath(ctx.dir), sealed);
  const digest = digestOf(sealed);
  ctx.trust.saveStoreRecord?.(storePath(ctx.dir), { newest: Date.parse(unsealStore(sealed, myIdentity(ctx), list).savedAt), newestDigest: digest, using: digest });
}

export function setSecret(ctx: StoreContext, name: string, value: string): void {
  checkName(name);
  if (value.length === 0) throw new CairnError('empty-value', `No value was given for ${name}; nothing changed.`);
  // Values reach a task as environment variables, which end at a NUL and which Linux caps at 128 KB each.
  if (value.includes('\0')) throw new CairnError('bad-value', `The value for ${name} is not text; nothing changed.`);
  if (Buffer.byteLength(value) > MAX_VALUE) throw new CairnError('bad-value', `The value for ${name} is over ${MAX_VALUE / 1024} KB, too large for an environment variable; nothing changed.`);
  const list = approvedMembers(ctx);
  const previous = readStore(ctx, list);
  write(ctx, { ...previous.secrets, [name]: value }, list, previous);
}

export function unsetSecret(ctx: StoreContext, name: string): boolean {
  checkName(name);
  const list = approvedMembers(ctx);
  const previous = readStore(ctx, list);
  if (!Object.hasOwn(previous.secrets, name)) return false;
  const { [name]: _gone, ...rest } = previous.secrets;
  write(ctx, rest, list, previous);
  return true;
}

/** Create a store whose only member is you. */
export function initStore(ctx: StoreContext, name: string): MemberKey {
  if (existsSync(storePath(ctx.dir)) || existsSync(membersPath(ctx.dir))) throw new CairnError('store-exists', 'There is already a store here; it was left alone.');
  const key = memberKeyOf(ownKey(ctx.identity).identity);
  const list: MemberList = { project: randomBytes(16).toString('hex'), members: checkMembers([{ name, ...key }]) };
  writeAtomic(membersPath(ctx.dir), serializeMembers(list));
  ctx.trust.allow(membersPath(ctx.dir), membersHash(list));
  write(ctx, {}, list);
  return key;
}

async function confirmMembers(presence: Presence, question: string, list: MemberList): Promise<void> {
  const ok = await presence.confirm(`${question}\n${describeMembers(list)}`, membersHash(list).slice(0, 8));
  if (!ok) throw new CairnError('not-approved', 'Not approved; nothing changed.');
}

/** A person approves the member list as it is now, for example after pulling a teammate's change. */
export async function approveMembers(ctx: StoreContext, presence: Presence): Promise<MemberList> {
  const list = readMembers(ctx.dir);
  await confirmMembers(presence, 'These keys will be able to read every secret saved from this machine, and to sign stores it accepts. Approve?', list);
  ctx.trust.allow(membersPath(ctx.dir), membersHash(list));
  return list;
}

async function changeMembers(ctx: StoreContext, presence: Presence, question: string, current: MemberList, next: MemberList): Promise<void> {
  const previous = readStore(ctx, current); // before asking: fail early if we cannot re-encrypt
  await confirmMembers(presence, question, next);
  write(ctx, previous.secrets, next, previous);
  writeAtomic(membersPath(ctx.dir), serializeMembers(next));
  ctx.trust.allow(membersPath(ctx.dir), membersHash(next));
}

/** Add a member and re-encrypt, so they can read the store. */
export async function addMember(ctx: StoreContext, presence: Presence, member: Member): Promise<void> {
  // The current list must already be approved, or an unnoticed key would be approved along with the new one.
  const current = approvedMembers(ctx);
  const next = { ...current, members: checkMembers([...current.members, member]) };
  await changeMembers(ctx, presence, `Give "${member.name}" access to every secret? The members will be:`, current, next);
}

/**
 * Remove a member and re-encrypt. This does not take back what they already have: they can still open older copies of
 * the store (it stays in version history). The returned names are the secrets to rotate at their providers.
 */
export async function removeMember(ctx: StoreContext, presence: Presence, name: string): Promise<{ rotate: string[] }> {
  const current = approvedMembers(ctx);
  if (!current.members.some((m) => m.name === name)) throw new CairnError('no-such-member', 'No member has that name.');
  const next = { ...current, members: current.members.filter((m) => m.name !== name) };
  if (!listed(next, memberKeyOf(myIdentity(ctx)))) throw new CairnError('not-a-member', 'You cannot remove yourself; ask another member to.');
  const rotate = secretNames(ctx);
  await changeMembers(ctx, presence, `Remove "${name}"? The members will be:`, current, next);
  return { rotate };
}

/** The store as the source of values for runTask. Decrypts once, on first use. */
export function storeSource(ctx: StoreContext): SecretSource {
  let secrets: Secrets | undefined;
  return {
    get: async (name) => {
      secrets ??= openStore(ctx);
      return Object.hasOwn(secrets, name) ? secrets[name] : undefined;
    },
  };
}
