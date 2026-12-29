# Changelog

Versions before 1.0 may change between minor releases; each change that could break a caller is marked **breaking**.

## 0.4.0

Catches a leaked secret early. Nothing here breaks a caller of 0.3.0, and stores and approvals carry over.

- **A task that prints a secret is reported** when it ends: which secret, and in how many places. It was already hidden; now you know to fix it. `runTask` takes an optional `onPrinted`.
- **`cairn scan`** looks for your store's own values, encoded copies included, in the project's files and in all of its git history, and says which of them a remote branch has.
- **`cairn scan --before-commits`** has git check each commit and stop one with a secret in it. It needs no passphrase while unlocked; the unlocked process then answers only about values that cannot be guessed.
- **Leaked secrets are remembered** until a new value is saved: every use of the store says so, and `doctor` fails. `cairn leaked <NAME>` marks one, and `--dismiss` stops the reminder. The record, `leaks.json`, holds names, dates and places only.
- The redactor counts what it hides, by name, in `replaced`.
- If Cairn was unlocked when you updated, run `cairn lock` and `cairn unlock` once, so the unlocked process is the new version.

## 0.3.0

- **Older stores are judged by git history too.** A new clone now notices one put back, because the newer signed stores are in the branch's history. Switching to a branch with an older store no longer stops you: Cairn warns once and carries on. `accept-older` is left for going back on the same branch.
- **Linux: a task can commit**, when its `sandbox` has `"commit": true`. It works on a copy of `.git`; its commits and tags are added to your repository when it ends, and nothing else it wrote there is kept.
- **Linux: tasks can no longer reach abstract sockets**, such as an X11 display's. Where any program is listening on one, new Unix sockets are refused, unless the task has `"sockets": true`. The kernel's key store and io_uring are always refused.
- Linux: Cairn names any git repository a task made inside the project.
- **The redactor takes values apart**: each text field of a value that is JSON, such as a service account file, and each value in a list of `NAME=value` lines, is matched on its own.
- `doctor` and `unlock` say what is missing for the Linux sandbox and how to install it. `scripts/bwrap.apparmor` is the profile Ubuntu 24.04 needs.
- **Breaking** for a `TrustStore` of your own: `storeRecord` and `saveStoreRecord` replace `newestSeen` and `recordSeen`. `StoreContext` has an optional `warn`.

## 0.2.0

- **Security: a way out of the macOS sandbox is closed.** In 0.1.0 a task started by `cairn unlock` could write `.git/commondir`, or the same file for a worktree, which points git at another folder for its settings. The next git command you ran there would start a program of the task's choosing, outside the sandbox. Tasks can no longer write either. Update if you use `cairn unlock`.
- **Multi-line values**: `cairn set <NAME> --multiline` takes a paste, and `--file <path>` copies a file. The redactor also matches each line of such a value on its own, so a PEM key is caught when a program indents, prefixes or joins its lines, and when its line ends are written as `\n`. Values over 100 KB, or that are not text, are refused.
- **An older store put back is refused** (`older-store`), until a person runs `cairn accept-older`. Switching to a branch with an older store asks too. **Breaking** for `openStore` and `runTask` with `FileTrustStore`: they can now refuse a store they accepted before. `TrustStore` has two new optional methods, `newestSeen` and `recordSeen`; one without them does not check.
- **Linux sandbox** for tasks started by `unlock`, using bubblewrap. It refuses, as before, where none can be applied.
- `SecretInput.read` takes an optional second argument, `{ lines }`.
- Tests run on Linux and macOS for every change, and releases are built and published by a workflow.

## 0.1.0 (2026-12-13)

The safety core, built against published incidents, and the post-quantum sealed team store.

- **`/manifest`**: `cairn.json` tasks as argument arrays plus the secret names each receives. Refuses shell strings, unknown keys, install tasks that receive secrets, and shells, environment dumpers or inline code that receive secrets. A fingerprint that ignores key order and `env` order but changes with any argument.
- **`/trust`**: approval by content hash, in an owner-only file that is ignored if another account can write it. Any change to the manifest needs approving again.
- **`/redact`**: scrubs a value in raw, reversed, hex, base64 (every alignment, both alphabets), URL and JSON forms, including across stream chunks, holding back only a tail that could still become a secret.
- **`/run`**: runs one named task with only its secrets, with no shell, removing other tasks' secrets from the environment, through the redactor.
- **`/doctor`**: finds plaintext `.env` files (counts, never values), checks for an agent deny rule, and reports the manifest's approval state.
- **`/age`**: the age file format with the post-quantum `mlkem768x25519` recipient (ML-KEM-768 with X25519, X-Wing, inside HPKE), on Node's built-in cryptography with no dependencies. `generateIdentity`, `encrypt`, `decrypt`. Post-quantum recipients only: classical `age1…` keys are refused. Passes age's published post-quantum test vectors and the specification's example key; checked in both directions against `age` 1.4.0 (`scripts/interop.sh`). No ASCII armor.
- **`/store`**: `cairn.secrets.age` plus `cairn.members.json`, no server. Reads and saves only with a member list a person approved on this machine. Removing a member re-encrypts and lists the secrets to rotate. The private key is encrypted with a passphrase (age's scrypt format, checked against its published vectors).
- Stores are signed (Ed25519 and ML-DSA-65, both required) and bound to the project. A store not signed by an approved member is refused. **Breaking** for stores made by earlier development builds: run `cairn init` again. `cairn whoami` prints a member key (`age1pq1…:<signing key id>`), which `members add` takes pasted or as a file.
- **`unlock` / `lock`**: a background process holds the unlocked key and only runs approved tasks. Approvals are signed with the key.
- Tasks started by `unlock` are sandboxed on macOS with a minimal environment; projects ask for more under a task's `sandbox` key, which is part of what is approved. `--no-sandbox` opts out.
- Fixed before release: a symlink to an approved manifest ran the task in the link's folder.
- **CLI**: `unlock`, `lock`, `init`, `set` (hidden prompt; refuses a value on the command line), `unset`, `list`, `run`, `whoami`, `members add|remove|approve`, `check`, `allow`, `doctor`.
- 146 of age's 147 published vectors are run (the armored ones must be refused); the one left needs a classical key.
- 408 tests, each attack in `docs/incidents.md` replayed against the real `run` path, and checked by deliberately breaking the code.
