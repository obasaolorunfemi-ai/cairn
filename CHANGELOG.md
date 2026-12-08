# Changelog

Versions before 1.0 may change between minor releases; each change that could break a caller is marked **breaking**.

## 0.1.0 (unreleased)

The safety core, built against published incidents, and the post-quantum sealed team store.

- **`/manifest`**: `cairn.json` tasks as argument arrays plus the secret names each receives. Refuses shell strings, unknown keys, install tasks that receive secrets, and shells, environment dumpers or inline code that receive secrets. A fingerprint that ignores key order and `env` order but changes with any argument.
- **`/trust`**: approval by content hash, in an owner-only file that is ignored if another account can write it. Any change to the manifest needs approving again.
- **`/redact`**: scrubs a value in raw, reversed, hex, base64 (every alignment, both alphabets), URL and JSON forms, including across stream chunks, holding back only a tail that could still become a secret.
- **`/run`**: runs one named task with only its secrets, with no shell, removing other tasks' secrets from the environment, through the redactor.
- **`/doctor`**: finds plaintext `.env` files (counts, never values), checks for an agent deny rule, and reports the manifest's approval state.
- **`/age`**: the age file format with the post-quantum `mlkem768x25519` recipient (ML-KEM-768 with X25519, X-Wing, inside HPKE), on Node's built-in cryptography with no dependencies. `generateIdentity`, `encrypt`, `decrypt`. Post-quantum recipients only: classical `age1…` keys are refused. Passes age's published post-quantum test vectors and the specification's example key; checked in both directions against `age` 1.4.0 (`scripts/interop.sh`). No ASCII armor.
- **`/store`**: `cairn.secrets.age` plus `cairn.members.json`, no server. Reads and saves only with a member list a person approved on this machine. Removing a member re-encrypts and lists the secrets to rotate. The private key is encrypted with a passphrase (age's scrypt format, checked against its published vectors).
- Stores are signed (Ed25519 and ML-DSA-65, both required) and bound to the project. A store not signed by an approved member is refused. **Breaking** for stores made by earlier builds of this unreleased version: run `cairn init` again. `cairn whoami` prints a member key (`age1pq1…:<signing key id>`), which `members add` takes pasted or as a file.
- **`unlock` / `lock`**: a background process holds the unlocked key and only runs approved tasks. Approvals are signed with the key.
- Tasks started by `unlock` are sandboxed on macOS with a minimal environment; projects ask for more under a task's `sandbox` key, which is part of what is approved. `--no-sandbox` opts out.
- Fixed before release: a symlink to an approved manifest ran the task in the link's folder.
- **CLI**: `unlock`, `lock`, `init`, `set` (hidden prompt; refuses a value on the command line), `unset`, `list`, `run`, `whoami`, `members add|remove|approve`, `check`, `allow`, `doctor`.
- 146 of age's 147 published vectors are run (the armored ones must be refused); the one left needs a classical key.
- 408 tests, each attack in `docs/incidents.md` replayed against the real `run` path, and checked by deliberately breaking the code.
