// The sandbox around tasks started by "cairn unlock": sandbox-exec on macOS, bubblewrap on Linux.
//
// Why: whoever asks the unlock process for a task may be able to edit the code that task runs, and may itself be
// confined. Without this, asking for a task would be a way out of that confinement. With it, edited code can still
// misuse the secrets that task is given (it has the network), but it cannot reach into the rest of the machine by the
// routes below. On macOS it is a list of denials: it closes what it names, not everything that exists. On Linux it is the
// reverse: the task sees only the folders listed, its own processes and its own /dev.
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, realpathSync, rmdirSync } from 'node:fs';
import { join, sep } from 'node:path';
import { CairnError } from './errors.js';
import { abstractListeners, taskFilter } from './seccomp.js';

const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
// Fixed places only: a bwrap found through PATH could be anybody's.
const BWRAP = ['/usr/bin/bwrap', '/run/current-system/sw/bin/bwrap'].find((p) => existsSync(p));

/** Extra access a task asks for in cairn.json. Part of what a person approves. */
export interface Allowances {
  /** Files or folders it may read, as "/…" or "~/…". */
  read?: string[];
  /** Files or folders it may write (and read). */
  write?: string[];
  /** Variables it receives from the terminal that ran "cairn unlock". */
  env?: string[];
  /** Linux: let it commit to the project's git repository. (On macOS a task always can.) */
  commit?: boolean;
  /** Linux: let it use Unix sockets even where that puts other programs, such as an X11 display, within its reach. */
  sockets?: boolean;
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
  if (process.platform === 'linux') {
    if (!BWRAP) return false;
    const [file, ...args] = [...within, BWRAP, ...NAMESPACES, '--ro-bind', '/', '/', '--proc', '/proc', '--dev', '/dev', 'true'];
    return spawnSync(file as string, args, { stdio: 'ignore' }).status === 0;
  }
  if (process.platform !== 'darwin') return false;
  // The probe needs a real rule: inside a sandbox, macOS lets an allow-everything profile through but no other.
  const [file, ...args] = [...within, SANDBOX_EXEC, '-p', '(version 1)(allow default)(deny lsopen)', '/usr/bin/true'];
  return spawnSync(file as string, args, { stdio: 'ignore' }).status === 0;
}

// Everything separate except the network. The task dies with the process that started it.
const NAMESPACES = ['--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-cgroup-try', '--new-session', '--die-with-parent'];

// What a Linux task can read outside its project. Not /run, /tmp, /var or /home, where other programs' sockets and files are.
const LINUX_SYSTEM = ['/usr', '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/libx32', '/etc', '/opt', '/nix', '/gnu', '/snap', '/home/linuxbrew/.linuxbrew', '/run/current-system'];

// Language version managers install interpreters under home. Programs only; no settings or credential files.
const TOOLCHAINS = [
  '.asdf', '.bun/bin', '.cargo/bin', '.fnm', '.local/share/fnm', '.local/share/mise', '.nvm/versions', '.pyenv/shims',
  '.pyenv/versions', '.rbenv', '.rustup', '.volta', '.local/share/pnpm', 'Library/Application Support/fnm', 'Library/pnpm',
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

export interface Confined {
  file: string;
  args: string[];
  /** Linux: a system-call filter, to be open for reading as file descriptor 3. */
  filter?: Buffer;
  /** Linux: whether that filter refuses Unix sockets. */
  noSockets?: boolean;
}

/** The command that runs `argv` sandboxed. `project` must already be a real path. */
export function confinedCommand(
  argv: string[],
  o: Confinement & { project: string; tmp: string; allow: Allowances; gitArgs?: string[] },
): Confined {
  const home = real(o.userHome);
  if (inside(home, o.project)) {
    throw new CairnError('unsafe-folder', 'cairn.json is in your home folder or above it, so a sandbox could not keep a task out of your files. Move it into a project folder.');
  }
  const expand = (p: string): string => {
    const full = p.startsWith('~/') ? join(home, p.slice(2)) : join(p);
    // A path inside the project is already allowed; as an extra it could only be a symlink leading somewhere else.
    if (inside(full, o.project)) throw new CairnError('bad-allowance', `"${p}" is inside the project, which the task can already use.`);
    return full;
  };
  const extraRead = (o.allow.read ?? []).map(expand);
  const extraWrite = (o.allow.write ?? []).map(expand);
  const places = { home, project: o.project, tmp: real(o.tmp), cairnHome: real(o.cairnHome), extraRead, extraWrite };
  if (process.platform !== 'linux') return macCommand(argv, places);
  const noSockets = !o.allow.sockets && abstractListeners();
  const filter = taskFilter(noSockets);
  return { ...linuxCommand(argv, places, o.gitArgs, filter !== null), ...(filter ? { filter, noSockets } : {}) };
}

interface Places {
  home: string;
  project: string;
  tmp: string;
  cairnHome: string;
  extraRead: string[];
  extraWrite: string[];
}

const CAIRN_FILES = ['cairn.json', 'cairn.secrets.age', 'cairn.members.json'];

const held = new Map<string, number>();

/**
 * Linux only. A project with no .git of its own would let a task make one, whose hooks and config git would later obey
 * outside the sandbox. A mount needs something to sit on, so put an empty folder there (git ignores one) while any task
 * runs. Returns what to call when the task ends.
 */
export function holdGitPlace(project: string): () => void {
  if (process.platform !== 'linux') return () => {};
  const git = join(project, '.git');
  const there = lstatSync(git, { throwIfNoEntry: false });
  if (there?.isSymbolicLink()) throw new CairnError('unsafe-folder', 'This project\'s .git is a symlink, which the sandbox cannot protect.');
  const count = held.get(git) ?? 0;
  if (there && count === 0) return () => {};
  if (!there) mkdirSync(git);
  held.set(git, count + 1);
  return () => {
    const left = (held.get(git) ?? 1) - 1;
    if (left > 0) return void held.set(git, left);
    held.delete(git);
    try {
      rmdirSync(git); // only if still empty
    } catch {
      /* someone has made a real repository there meanwhile */
    }
  };
}

/** Linux only: whether tasks can reach other programs' abstract sockets, for want of a filter for this processor. */
export function socketsExposed(): boolean {
  return process.platform === 'linux' && taskFilter(true) === null && abstractListeners();
}

/**
 * Linux only: git repositories a task has made inside the project. A mount cannot forbid them, and git obeys their
 * settings if you run it there. Found by when the folder last changed, which a program cannot set back.
 */
export function newRepositories(project: string, sinceMs: number): string[] {
  if (process.platform !== 'linux') return [];
  const r = spawnSync('find', [project, '-path', join(project, '.git'), '-prune', '-o', '-name', '.git', '-print0'], { encoding: 'utf8', maxBuffer: 1 << 26 });
  return (r.stdout ?? '').split('\0').filter((p) => p && (lstatSync(p, { throwIfNoEntry: false })?.ctimeMs ?? 0) >= sinceMs);
}

/** Linux only: why this machine cannot sandbox tasks, and what to do about it. */
export function sandboxAdvice(): string | null {
  if (process.platform !== 'linux' || canConfine()) return null;
  if (!BWRAP) {
    const how = [['/usr/bin/apt-get', 'sudo apt install bubblewrap'], ['/usr/bin/dnf', 'sudo dnf install bubblewrap'], ['/usr/bin/pacman', 'sudo pacman -S bubblewrap'], ['/usr/bin/zypper', 'sudo zypper install bubblewrap'], ['/sbin/apk', 'sudo apk add bubblewrap']].find(([tool]) => existsSync(tool as string));
    return `"cairn unlock" needs bubblewrap to sandbox tasks. Install it${how ? `: ${how[1]}` : ' with your package manager'}.`;
  }
  return '"cairn unlock" cannot sandbox tasks: bubblewrap is installed but may not create user namespaces. On Ubuntu 24.04 and later, allow it with the AppArmor profile in the README. Inside a container, the container has to allow them.';
}

/** bubblewrap: start from an empty, read-only root and put in only what the task may see. Later binds cover earlier ones. */
function linuxCommand(argv: string[], o: Places, gitArgs: string[] | undefined, filtered: boolean): { file: string; args: string[] } {
  const readOnly = (paths: string[]): string[] => paths.flatMap((p) => ['--ro-bind-try', p, p]);
  const args = [
    ...NAMESPACES,
    ...(filtered ? ['--seccomp', '3'] : []),
    ...readOnly(LINUX_SYSTEM),
    ...readOnly([real('/etc/resolv.conf')]), // usually a link into /run
    '--proc', '/proc',
    '--dev', '/dev',
    '--dir', '/tmp',
    '--dir', o.home,
    ...readOnly([...TOOLCHAINS.map((t) => join(o.home, t)), ...o.extraRead]),
    ...o.extraWrite.flatMap((p) => ['--bind-try', p, p]),
    '--bind', o.tmp, o.tmp,
    '--bind', o.project, o.project,
    // What git or Cairn would later act on outside the sandbox. All of .git, not only its config and hooks: a mount over
    // one file is lost when git outside replaces that file, and .git/commondir can point git at other config.
    ...(gitArgs ?? readOnly([join(o.project, '.git')])),
    ...readOnly(CAIRN_FILES.map((f) => join(o.project, f))),
    '--tmpfs', o.cairnHome,
    '--remount-ro', o.cairnHome,
    '--remount-ro', '/',
    '--chdir', o.project,
    '--',
    ...argv,
  ];
  return { file: BWRAP ?? '/usr/bin/bwrap', args };
}

/** sandbox-exec: allow everything, then take away the routes out. */
function macCommand(argv: string[], o: Places): { file: string; args: string[] } {
  const { home } = o;
  const params: string[] = [];
  const param = (value: string): string => {
    const name = `P${params.length}`;
    params.push('-D', `${name}=${value}`);
    return `(param "${name}")`;
  };
  const subpaths = (paths: string[]): string => paths.map((p) => `(subpath ${param(p)})`).join(' ');

  const extraRead = o.extraRead.map(real);
  const extraWrite = o.extraWrite.map(real);

  const project = param(o.project);
  const tmp = param(o.tmp);
  const userHome = param(home);
  const cairnHome = param(o.cairnHome);
  const readable = subpaths([...TOOLCHAINS.map((t) => join(home, t)), ...extraRead, ...extraWrite]);
  const writable = extraWrite.length ? subpaths(extraWrite) : '';
  const cairnFiles = CAIRN_FILES.map((f) => `(literal ${param(join(o.project, f))})`).join(' ');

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
; (commondir, and the one in each worktree, can point git at a folder with other config and hooks)
(deny file-write* (regex #"/\\.git(/(hooks|config[^/]*|commondir|modules|worktrees)(/.*)?)?$") ${cairnFiles})
; reading: nothing else under home
(deny file-read-data (subpath ${userHome}))
(allow file-read-data (subpath ${project}) ${readable})
; other terminals, where a passphrase is typed
(deny file-read-data file-write* (regex #"^/dev/(tty|pty|cu\\.)"))
(deny file-read* file-write* (subpath ${cairnHome}))
`;
  return { file: SANDBOX_EXEC, args: [...params, '-p', profile, '--', ...argv] };
}
