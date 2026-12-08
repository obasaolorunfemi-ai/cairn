// The sandbox around tasks started by "cairn unlock" (macOS, sandbox-exec).
//
// Why: whoever asks the unlock process for a task may be able to edit the code that task runs, and may itself be
// confined. Without this, asking for a task would be a way out of that confinement. With it, edited code can still
// misuse the secrets that task is given (it has the network), but it cannot reach into the rest of the machine by the
// routes below. It is a list of denials: it closes what it names, not everything that exists.
import { spawnSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { join, sep } from 'node:path';
import { CairnError } from './errors.js';

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

/** Extra access a task asks for in cairn.json. Part of what a person approves. */
export interface Allowances {
  /** Files or folders it may read, as "/…" or "~/…". */
  read?: string[];
  /** Files or folders it may write (and read). */
  write?: string[];
  /** Variables it receives from the terminal that ran "cairn unlock". */
  env?: string[];
}

export interface Confinement {
  userHome: string;
  cairnHome: string;
}

/**
 * Whether this machine can sandbox a task (false inside another sandbox, which cannot be nested).
 * `within` runs the check under a wrapper command, so a test can ask the question from inside a sandbox.
 */
export function canConfine(within: string[] = []): boolean {
  if (process.platform !== 'darwin') return false;
  // The probe needs a real rule: inside a sandbox, macOS lets an allow-everything profile through but no other.
  const [file, ...args] = [...within, SANDBOX_EXEC, '-p', '(version 1)(allow default)(deny lsopen)', '/usr/bin/true'];
  return spawnSync(file as string, args, { stdio: 'ignore' }).status === 0;
}

// Language version managers install interpreters under home. Programs only; no settings or credential files.
const TOOLCHAINS = [
  '.asdf', '.bun/bin', '.cargo/bin', '.fnm', '.local/share/fnm', '.local/share/mise', '.nvm/versions', '.pyenv/shims',
  '.pyenv/versions', '.rbenv', '.rustup', '.volta', 'Library/Application Support/fnm', 'Library/pnpm',
];

// Everything else in the unlocking terminal's environment (tokens, agent sockets) is left behind.
const PASSED = ['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'COLORTERM', 'TZ', 'FORCE_COLOR', 'NO_COLOR', 'NODE_ENV'];

export function confinedEnv(base: NodeJS.ProcessEnv, extra: string[], tmp: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    // Tools that would otherwise stop on a settings file they may not read.
    GIT_CONFIG_GLOBAL: '/dev/null',
    npm_config_userconfig: '/dev/null',
    npm_config_cache: join(tmp, 'npm'),
    npm_config_update_notifier: 'false',
    TMPDIR: tmp,
  };
  for (const name of [...PASSED, ...extra]) if (base[name] !== undefined) env[name] = base[name];
  return env;
}

const inside = (path: string, folder: string): boolean => path === folder || path.startsWith(folder.endsWith(sep) ? folder : folder + sep);

const real = (path: string): string => {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
};

/** The command that runs `argv` sandboxed. `project` must already be a real path. */
export function confinedCommand(
  argv: string[],
  o: Confinement & { project: string; tmp: string; allow: Allowances },
): { file: string; args: string[] } {
  const home = real(o.userHome);
  if (inside(home, o.project)) {
    throw new CairnError('unsafe-folder', 'cairn.json is in your home folder or above it, so a sandbox could not keep a task out of your files. Move it into a project folder.');
  }
  const params: string[] = [];
  const param = (value: string): string => {
    const name = `P${params.length}`;
    params.push('-D', `${name}=${value}`);
    return `(param "${name}")`;
  };
  const subpaths = (paths: string[]): string => paths.map((p) => `(subpath ${param(p)})`).join(' ');

  const expand = (p: string): string => {
    const full = p.startsWith('~/') ? join(home, p.slice(2)) : join(p);
    // A path inside the project is already allowed; as an extra it could only be a symlink leading somewhere else.
    if (inside(full, o.project)) throw new CairnError('bad-allowance', `"${p}" is inside the project, which the task can already use.`);
    return real(full);
  };
  const extraRead = (o.allow.read ?? []).map(expand);
  const extraWrite = (o.allow.write ?? []).map(expand);

  const project = param(o.project);
  const tmp = param(real(o.tmp));
  const userHome = param(home);
  const cairnHome = param(real(o.cairnHome));
  const readable = subpaths([...TOOLCHAINS.map((t) => join(home, t)), ...extraRead, ...extraWrite]);
  const writable = extraWrite.length ? subpaths(extraWrite) : '';
  const cairnFiles = ['cairn.json', 'cairn.secrets.age', 'cairn.members.json'].map((f) => `(literal ${param(join(o.project, f))})`).join(' ');

  // The last matching rule wins, so the order matters.
  const profile = `(version 1)
(allow default)
; other processes: their environment, their debuggers, signals (neither "(target others)" form blocks these)
(deny sysctl-read (sysctl-name-prefix "kern.procargs"))
(deny process-info*)
(allow process-info* (target same-sandbox))
(deny signal)
(allow signal (target same-sandbox))
; getting something outside to run code
(deny lsopen)
(deny job-creation)
(deny appleevent-send)
(deny network-outbound (remote unix-socket))
(allow network-outbound (literal "/private/var/run/mDNSResponder") (subpath ${tmp}) (subpath ${project}))
; the keychain and the clipboard
(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc") (global-name "com.apple.pasteboard.1"))
; writing: the project and this task's own temporary folder
(deny file-write*)
(allow file-write* (subpath ${project}) (subpath ${tmp}) (literal "/dev/null") (literal "/dev/dtracehelper") ${writable})
; but not what git or Cairn would later act on outside the sandbox
(deny file-write* (regex #"/\\.git(/(hooks|config[^/]*|modules)(/.*)?)?$") ${cairnFiles})
; reading: nothing else under home
(deny file-read-data (subpath ${userHome}))
(allow file-read-data (subpath ${project}) ${readable})
; other terminals, where a passphrase is typed
(deny file-read-data file-write* (regex #"^/dev/(tty|pty|cu\\.)"))
(deny file-read* file-write* (subpath ${cairnHome}))
`;
  return { file: SANDBOX_EXEC, args: [...params, '-p', profile, '--', ...argv] };
}
