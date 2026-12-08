# Can a macOS sandbox keep an agent away from a task's secrets?

Tested on macOS 27.2.1 with `sandbox-exec`, December 2026. Run it again with:

```bash
npm run build
```

```bash
python3 -I experiments/macos-sandbox/check.py
```

## Answer

**Partly.** A sandbox can stop an agent reading a running task directly. It cannot stop the agent getting a task's secrets by changing the code that task runs.

The first run of this test also found that `cairn unlock` let a confined agent out: it ran tasks with no sandbox, so an edited script had your full permissions. Unlocked tasks are now sandboxed too (`src/sandbox.ts`), and the last section of `check.py` confirms an edited script can no longer write outside the project or read other processes. It can still disclose the secrets that task is given.

## What the profile closes

| Route | Without a rule | With `agent.sb` |
|---|---|---|
| Read another process's environment from the kernel (what `ps eww` does) | secret read | blocked |
| Signal a Node program to open its debugger, then ask it | secret read | refused |
| Have macOS open an app the agent wrote | secret read | refused |
| Ask a program on a local socket to run something (tmux, Docker) | secret read | refused |
| Submit a launchd job | secret read with no sandbox | refused by any sandbox |
| Read or change `~/.config/cairn` | possible | refused (connecting to the unlock socket still works) |
| Write shell startup files, or programs in `/opt/homebrew/bin` | possible | refused |
| Write git hooks or config, which run later without a sandbox | possible | refused |
| Read another terminal, where a passphrase is typed | possible | refused |

Child processes, localhost servers, the npm registry, npm scripts and local git commits still work.

## Traps found on the way

- **`ps` failing proves nothing.** It runs as root, which no sandboxed process may start, so it fails in a profile that allows everything. The direct kernel read still works there.
- **`(target others)` does not block** either the process read or the signal. Deny everything, then allow back `(target same-sandbox)`.
- **The read needs two rules together** (`sysctl-read` of `kern.procargs` and `process-info*`). Either alone does nothing, even `(deny sysctl-read)` with no filter.
- **Protecting only the home folder is not enough.** Program folders outside it are writable.

## What it does not close

- **Code you run later.** An agent allowed to edit your project can change `package.json`, your source, `.husky` or editor task files. Cairn's sandbox contains an unlocked task, but when **you** run something outside any sandbox, it runs with everything. Read an agent's changes first.
- **The secrets of a task whose code the agent edits.** The task has them and has the network.
- **Programs listening on a network port**, such as a database or a browser's debugging port. Neither profile restricts connections to localhost.

## Not tested

- A real coding agent inside this profile. It would need to write its own settings folder, and anything it may write there (such as hooks that run commands) can be a way out. Claude Code's own command sandbox cannot be applied inside another one.
- Apple events (testing raises a permission prompt), a system debugger, Docker, SSH to this machine.
- Costs seen from the rules alone: no SSH agent, so no git over SSH with a stored key; no Docker; no writes to tool caches in your home folder.
- Linux.

This is a deny list over "allow everything". It closes the routes named above and says nothing about routes nobody has thought of. `sandbox-exec` is also marked deprecated by Apple.
