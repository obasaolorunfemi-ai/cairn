# Cairn

Lets a team share environment secrets without displaying them, and without putting them where an AI agent reads by default.

A normal `.env` file is plaintext that your editor, an install script or a coding agent can read without trying. Cairn keeps the values encrypted in your repository and lets a **named task** use them. The task runs with exactly the secrets it needs, and what it prints is scrubbed.

**Read this first:** Cairn keeps your key behind a passphrase and keeps values off the screen. It does not make a task's secrets unreadable to a program running as you: while a task runs, such a program can read them from the process list, and one that can edit your code can change what the task does with them. An agent that works on your code should be treated as able to get a task's secrets if it tries. [Where the protection stops](#what-cairn-does-not-do).

> **Status: 0.3, early software, not independently reviewed.** The safety core and the post-quantum team store both work and are tested. The store and key file have been checked against the real `age` program (1.4.0). An independent review has not happened yet (see [docs/post-quantum-plan.md](docs/post-quantum-plan.md)); until it does, do not rely on Cairn alone for secrets whose loss would be serious.

## The idea in four rules

1. **A manifest names the tasks that get secrets.** `cairn.json` lists each task as an argument array and the secret names it receives. An agent can ask for a task by name. It cannot ask for "anything, with the keys".
2. **A person approves the manifest.** The manifest lives in your repository, so a pull request can change it. It is untrusted until you run `cairn allow` in a terminal, and any change, even one argument, needs approving again.
3. **Secrets reach one process, and only what it prints is filtered.** The task starts directly (no shell) with its own secrets. Its output is scrubbed of each value in raw, base64 (any alignment), hex, URL, reversed and JSON forms, even when a value is split across chunks.
4. **Install tasks get nothing.** A task that runs `npm install`, `npx`, `pip install` and the like is refused if it is also given secrets.

```json
{
  "version": 1,
  "tasks": {
    "dev":     { "argv": ["npm", "run", "dev"], "env": ["DATABASE_URL", "STRIPE_KEY"] },
    "install": { "argv": ["npm", "install"],    "env": [] }
  }
}
```

## Install

```bash
npm install --global @extrafemi-ai/cairn
```

Needs Node 24.7 or later. Cairn has no dependencies and no install script.

## Use

```bash
cairn init alice          # create the store here; makes your key the first time
cairn set STRIPE_KEY      # type the value at a hidden prompt
cairn set TLS_KEY --file key.pem   # or --multiline, to paste several lines
cairn check               # is the manifest valid and safe?
cairn allow               # approve it as it is now (a person, at a terminal)
cairn run dev             # run a task with its secrets (asks for your passphrase)
cairn unlock              # enter it once instead; approved tasks then run without it for 8 hours
cairn lock                # end that now, stopping tasks it is running
cairn list                # names, never values
cairn doctor              # plaintext .env files? agent deny rules? manifest approved? leaked keys still in use?
cairn scan                # are any of your secrets in this project's files or git history?
cairn scan --before-commits   # have git check every commit, and stop one with a secret in it
```

Commit `cairn.json`, `cairn.secrets.age` and `cairn.members.json`. Never put a value on the command line: Cairn refuses it, because your shell has already saved it to history. A multi-line value is filtered from output line by line as well as whole, and a value that is JSON or `NAME=value` lines field by field, because programs take such values apart. After `--file`, the file is still there in plaintext: delete it.

## Your passphrase, and unlocking

Your private key is `~/.config/cairn/identity.age`, encrypted with your passphrase in age's own format. In an emergency `age` alone (1.3 or later) reads a store with it: `age -d -i ~/.config/cairn/identity.age cairn.secrets.age`, which prints the values. Copying the file gets nobody anything without the passphrase, so make it a long one. It cannot be recovered.

`cairn unlock` starts a background process that holds the key and does two things: run approved tasks, and check a commit for secrets. Your editor or agent can then say `cairn run dev` without any passphrase. It cannot ask that process for the key or a value, or add arguments or environment variables. Tasks get no keyboard input, and stop if you press Ctrl-C, run `cairn lock`, or the unlock expires. Without unlocking, `cairn run` asks for the passphrase each time and the task can read the keyboard.

### Unlocked tasks are sandboxed

Whoever asks for a task may be able to edit the code it runs. So tasks started by the unlock process run in a sandbox (`sandbox-exec` on macOS, bubblewrap on Linux):

| A task can | A task cannot |
|---|---|
| read and write the project | write anywhere else, except its own temporary folder |
| use the network, serve on a port | read anything else in your home folder (language version managers excepted) |
| start child processes | see, signal or debug other processes |
| use its own secrets | reach the keychain, clipboard, other terminals, other programs' local sockets, or open apps |
| | change `cairn.json`, the store, the member list, git hooks or git config |

It also gets only a few variables from your terminal (`PATH`, `HOME`, `LANG` and the like), not your other tokens. If a project needs more, say so in `cairn.json`. `cairn allow` shows it, and any change needs approving again:

```json
"dev": { "argv": ["npm", "run", "dev"], "env": ["DATABASE_URL"],
         "sandbox": { "read": ["~/.config/some-tool"], "write": ["~/.turbo"], "env": ["NEXT_TELEMETRY_DISABLED"] } }
```

**What the sandbox does not do:** an edited script can still send away the secrets that task is given; it can still connect to programs listening on this machine; and what it writes into your project runs with no sandbox when you run it yourself.

**On Linux** install bubblewrap first (`sudo apt install bubblewrap`); `cairn doctor` says if anything is missing. Ubuntu 24.04 and later also need [this AppArmor profile](https://github.com/obasaolorunfemi-ai/cairn/blob/main/scripts/bwrap.apparmor), which lets bubblewrap do its job:

```bash
sudo cp bwrap.apparmor /etc/apparmor.d/bwrap
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

Three more differences there, each of which `cairn allow` shows:
- `.git` is read-only unless the task's `sandbox` has `"commit": true`. Such a task works on a copy, and its new commits and tags are added to your repository when it ends.
- Where another program is listening on an abstract socket, as an X11 display does, tasks are refused new Unix sockets. A task that needs them can have `"sockets": true`, which puts those programs within its reach.
- A folder listed under `write` must already exist.

Where a sandbox cannot be applied, `cairn unlock` refuses. `cairn unlock --no-sandbox` runs tasks without one: only do that if nothing you distrust can edit your code. `cairn run` with your passphrase typed is never sandboxed.

Everything else still asks for the passphrase while unlocked: reading names, saving, approving, changing members. Approvals are signed with your key, so editing the approval file approves nothing.

## Catching a leak early

**When a task prints a secret,** Cairn hides it and says so when the task ends: which secret, and in how many places. The value did not get out that time. Without Cairn, or in a log Cairn does not filter, it would have. `cairn doctor` lists any printed in the last week, in case nobody was watching.

**`cairn scan`** looks for the values in your store, not for things that look like keys. It reads every file in the repository, ignored ones included, and everything git has: all branches, tags, stashes, commit messages, and commits since replaced. It finds a value as it is, in the encodings listed above and in UTF-16, and tells you whether a remote branch you know of has it. It prints names and places, never values.

**`cairn scan --before-commits`** adds a git hook that checks what each commit changes and stops it if a secret is there. Keep Cairn unlocked, or it asks for your passphrase each time. With no terminal to ask in, a commit is refused rather than let through unchecked, and so is one made by a sandboxed task, which cannot reach Cairn. Git does not share hooks, so each teammate runs this once. `git commit --no-verify` skips it.

**A secret found in git history is marked for replacing,** and Cairn says so every time you use the store, until you save a new value. `cairn leaked <NAME>` marks one yourself, for example after pasting it in a chat. Add `--dismiss` if a value does not need replacing.

All of this happens on your computer and nothing is sent anywhere. What it cannot do:
- See a key that was stolen without being printed or saved in the project, or one being used by someone else. Only the service that issued the key can see that, so look at its usage page.
- Look for a value that is too short or too ordinary to tell apart, such as `production`. It names those. While unlocked, the commit check also leaves out values that could be guessed, and says how many.
- Look inside compressed files, `node_modules`, or files over 32 MB. It says if it left out a large one.
- Look for a value you have already replaced.
- Tell your teammates. The reminders are kept on your computer.

## Sharing with a team

No server. The store is one [age](https://age-encryption.org) file in your repository, encrypted to each member's post-quantum key and signed by whoever saved it.

1. The new person runs `cairn whoami` and sends you the line it prints. It is public, and long, so a file is easiest: `cairn whoami > bob.key`.
2. You run `cairn members add bob bob.key` (or paste the line in place of the file name), confirm the fingerprint with them, and commit.
3. They pull, check every fingerprint with its owner, and run `cairn members approve`. Until then they can read nothing.

The member list is a file in the repository, so a pull request could add a stranger's key. Cairn therefore reads and saves only with a list a person approved on that machine, and shows the list whenever it differs. After a teammate changes it, approve it again before your tasks will run.

**A swapped store is refused.** The members' public keys are in the repository, so anyone who can write to it could encrypt a file of their own to them, say with a database address pointing at their server. Cairn uses a store only if a member on your approved list signed it for this project. Signatures are Ed25519 and ML-DSA-65 (post-quantum), and both must be valid. Your signing keys are derived from your one private key, so there is nothing more to back up. `cairn list` says who saved the store last. Each case is tried in [`src/swapped-store.test.ts`](src/swapped-store.test.ts).

**An older store is refused.** Putting back a store that a member really did sign would bring old values back. Cairn compares the store with the newest you have used in that folder and with every signed store in the branch's git history, so this works in a new clone too. Switching to a branch that has an older store is fine: Cairn says so and carries on. If you meant to go back on the same branch, `cairn accept-older` shows you what it is and asks.

What this does not stop: an older store in a history that was rewritten before you cloned it, or in a shallow clone; and any member changing any value. The approval is the root of all of it: if you approve a list with a stranger on it, their stores are accepted.

`cairn members remove bob` re-encrypts without them. It cannot take back what they already had: old copies stay in version history, so **rotate the secrets at their providers**. Cairn prints which ones.

## As a library

```ts
import { runTask, FileTrustStore, memorySource } from '@extrafemi-ai/cairn';

const code = await runTask({
  manifestPath: 'cairn.json',
  task: 'dev',
  trust: new FileTrustStore(),
  source: memorySource({ DATABASE_URL: '…', STRIPE_KEY: '…' }), // or your own SecretSource
});
```

Parts are separate imports: `/redact` (the scrubber, usable on its own for any log or agent output), `/manifest`, `/trust`, `/run`, `/store`, `/age`, `/doctor`.

## Built against real attacks

Each of these is a regression test in [`src/incidents.test.ts`](src/incidents.test.ts). Sources and what each one taught are in [docs/incidents.md](docs/incidents.md).

| Attack | What Cairn does |
|---|---|
| A task prints its environment (`printenv`, a leaked `ps` listing in its output) | Shows `[cairn:NAME]`; other tasks' secrets are removed from the environment. It does **not** stop an agent running `ps` itself while the task runs |
| Encoding to dodge secret scanners (base64) | Matches every encoding listed above |
| The Nx / s1ngularity install-script attack | Refuses install tasks that get secrets |
| A pull request edits repository config | Manifest is untrusted until approved; any change re-prompts |
| A command validator fooled by quoting | Programs start without a shell, so shell syntax is just text |
| `.claudeignore` / `.gitignore` do not stop an agent reading `.env` | No plaintext file to read; `doctor` finds and counts any that remain |
| A pull request adds a key to the member list | Nothing is encrypted to it until a person approves the list |
| An older signed store is put back | Refused until a person accepts it |
| A task points git at settings of its own, for you to trigger later | The sandbox keeps tasks out of git's settings and hooks |
| A symlink to your approved manifest, planted beside other scripts | Tasks run in the manifest's real folder |

## What Cairn does not do

- **It does not hide a running task's secrets from programs running as you.** Secrets reach a task as environment variables, and macOS and Linux let you read the environment of your own processes (`ps eww`, `/proc`). An agent that can run commands can start a task and then look.
- **It does not control what your code does with a secret.** The approval covers the command in `cairn.json`, not the scripts it runs. An agent that can edit `package.json` or your source can make `dev` send the values anywhere.
- **It cannot protect the key from a program that records your typing** or reads the memory of the unlocked process. The unlock process refuses Node's debugger signal and takes no code from `NODE_OPTIONS`, but a system debugger is a matter for the operating system.
- **What separation can and cannot fix:** running the agent as another user, or in a sandbox that cannot see your processes or `~/.config/cairn`, closes the process-list route and protects the key. It does not help if the agent may also edit the code your tasks run, which a coding agent usually may. There the only check is reading its changes before you run them. A macOS sandbox profile for the agent, [tested here](experiments/macos-sandbox/README.md), closes the process-list route.
- **It cannot miss what is not there.** If someone rewrites the branch to drop the newer stores before you first clone it, the older one looks like the latest.
- **It cannot stop a determined agent that already holds a value.** A process that legitimately has a secret can send it out by a route no output filter sees (one reported attack leaked a key a character at a time through an allowed website's download counter). The defence is the agent never holding the value, which is why tasks are allowlisted and approved.
- **The member prompts are a typed code, after your passphrase.** Prompts read `/dev/tty`, not stdin, so unattended scripts and non-interactive agent shells cannot answer them.
- **Redaction cannot catch arbitrary transformations** (encryption, splitting a value across many separate lines, a custom cipher).

See [SECURITY.md](SECURITY.md).

## Requirements

macOS or Linux (with bubblewrap, for `cairn unlock`), Node 24.7 or later (the post-quantum format uses Node's built-in ML-KEM). No dependencies.
