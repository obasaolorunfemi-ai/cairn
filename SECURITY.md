# Security

## Reporting a problem

Please report a vulnerability privately, not in a public issue: use GitHub's **Report a vulnerability** button on the Security tab of this repository. Say what you found, how to reproduce it, and which version.

## What this package is, for supply-chain purposes

- **No runtime dependencies.** Cairn uses Node's built-in modules only. Installing it brings in nothing else.
- **No postinstall script.** Installing never runs code.
- **No network access, no telemetry, no logging.** Cairn never sends a value, and stores values only encrypted. Its error messages name tasks and variables, never values (a test checks this).
- **Five files written, none holding a plaintext value:** `cairn.secrets.age` (encrypted) and `cairn.members.json` (public keys) in the project; `trust.json` (signed hashes, and when the newest store used was saved), `leaks.json` (see [Leaks](#leaks)) and `identity.age` (your private key, encrypted with your passphrase) in `~/.config/cairn`; plus the `agent.sock` socket there while unlocked. Tests search the folders for every secret after tasks have run. `cairn scan --before-commits` also writes a git hook, which holds no secret.

## What it defends against, and what it does not

The design follows published incidents; see [docs/incidents.md](docs/incidents.md).

**Defends against:** an agent or script reading a plaintext `.env`; secrets appearing in task output, logs or context; a copied key file or an edited approval file; an install script receiving secrets; a repository change quietly widening what a task can read; the store being replaced by someone who is not a member; shell-quoting tricks in a command; encoded copies of a value in output.

**Does not defend against:**
- A program running as you reading a running task's environment (`ps eww`, `/proc/<pid>/environ`). **Confirmed on macOS and Linux.** Environment variables cannot be hidden from the same user.
- A program that can edit the code a task runs (`package.json` scripts, your source). The approval covers `cairn.json` only.
- A program recording your passphrase, replacing the `cairn` program, or reading the unlocked process's memory.
- Guessing your passphrase against a copied key file. scrypt (2^18) slows each guess; length is what protects you.
- Someone putting back an older store that a current member signed, where neither this machine's record nor the branch's git history has a newer one: a history rewritten before you cloned it, a shallow clone, or no git at all on a machine new to the store. See [Older stores](#older-stores).
- A member changing or deleting values. Every member can write.
- A removed member reading what they already could. Rotate the secrets.
- A task, or the program it runs, deliberately sending a value somewhere. A process that holds a secret can leak it. Keep tasks few, and review the manifest before approving it.
- Encodings the redactor does not list (encryption, a custom cipher, a value split across many lines).
- A compromised machine or a compromised Cairn release. Version 0.1.0 was published from a maintainer's computer, so it carries no build provenance and no release signature; check the package against the repository yourself. Later versions are meant to be published by this repository's release workflow, with provenance; `npm view @extrafemi-ai/cairn dist.attestations` shows whether the version you have was.

## Approval and trust

The manifest is untrusted until a person approves it with `cairn allow` and their passphrase, read from the controlling terminal (`/dev/tty`). Approval is by content hash and the manifest's real path, so any change to a task, an argument or a secret name needs approving again. Each record is signed (HMAC-SHA256 under a key derived from your private key), so writing to `trust.json` approves nothing. Someone who can write the file can put back an earlier record you did sign, which approves only that earlier manifest.

## The unlocked process

`cairn unlock` holds the key in a background process listening on a socket only your account can open. It accepts four requests: status, lock, run a named task from a manifest you approved, and check a commit for secrets (see [Leaks](#leaks)). It takes no arguments or environment from the caller. It is started with Node's debugger signal disabled and without `NODE_OPTIONS`, and receives the key on standard input, never in arguments or the environment. Any program running as you can use it to run approved tasks, check a commit, or lock it.

Because the caller may be confined and may have edited a task's code, tasks it starts are sandboxed (`src/sandbox.ts`) and receive a minimal environment. `src/sandbox.test.ts` replaces a task's script with one that tries to get out, on both systems. `cairn unlock` refuses where it cannot sandbox; `--no-sandbox` turns the sandbox off. Known to remain on both: connections to services listening on localhost; files written into the project that you later run yourself; the task's own secrets.

**macOS** uses `sandbox-exec`, which Apple marks as deprecated. It is a list of denials over "allow everything": it closes the routes it names. Also remaining: reads outside your home folder (other volumes, temporary folders).

**Linux** uses bubblewrap. The task sees only system folders (`/usr`, `/etc`, `/opt` and the like), language version managers, the project and its own temporary folder, with its own processes and devices. All of the project's `.git` is read-only, unless an approved `"commit": true` gives the task a copy (`src/lendgit.ts`): only its object store is the real one, and when the task ends the branches and tags it moved are read from the copy as hashes and set by git, which refuses any that changed meanwhile. Settings and hooks the task writes there are thrown away.

A system-call filter (`src/seccomp.ts`, for x86-64 and 64-bit ARM) refuses the kernel's key store, io_uring and 32-bit calls. When the task starts and any program is listening on an abstract Unix socket, which a mount cannot hide and which on an X11 desktop includes the display, the filter also refuses new Unix sockets. An approved `"sockets": true` lifts that. Also remaining:
- Such a program that starts listening while a task is already running is within that task's reach. So are they all on other processors, where there is no filter; `cairn unlock` warns there.
- A task can create a new git repository in a subfolder of the project, with hooks and settings that git obeys if you run it in that subfolder. Cairn names any it finds when the task ends.

**Version 0.1.0 had a way out on macOS.** A task could write `.git/commondir`, which points git at another folder for its settings, and the next `git status` you ran would start a program of its choosing. Fixed in 0.2.0: update if you use `cairn unlock`.

 It ends after 8 hours by default (24 at most).

## Members

The member list is untrusted, like the manifest. Cairn reads and saves only with a list whose project id, names and keys a person approved on that machine; adding, removing and approving all read the confirmation from `/dev/tty`. `cairn init` approves a list holding only your own key. All of these need your passphrase.

Each save is signed with the saver's Ed25519 and ML-DSA-65 keys, over the secrets, the time and the project id, inside the encryption. Reading checks that the signer is on the approved list, that both signatures are valid and that the project matches, and otherwise uses nothing from the file. The approval is the only thing that says whose signature counts, so someone joining has nothing to compare the first list with except the fingerprints their teammates read to them. If both files are replaced with a pair from another project that has the same members, Cairn asks for approval again and the only visible difference is the project id. A removed member's signature stops counting at once.

## Older stores

A signature shows who saved a store, not that it is the latest. Cairn refuses an older one (`older-store`), for reading and for saving over, until a person runs `cairn accept-older`. It has two things to compare with:

- **Git history** (`src/git.ts`). Every version of the store in the commits the branch leads to, and in those that it or the remote branch it follows led to before being moved back. Versions count only if an approved member signed them, so a false newer one cannot be planted. This works in a new clone. If git cannot read the whole of it (a damaged or partial clone, or a history too slow to read), the store is refused rather than assumed to be the latest. A shallow clone is complete as far as git can tell, so it is not refused.
- **This machine's record** of the newest store used at that path, signed like an approval.

A store older than the record, committed on a branch whose history never had the newer one, while git still has the newer one on another branch, is what switching branch looks like. Cairn then warns and carries on, without lowering the record. So someone who can push can offer a branch with old values, and you would have to switch to it and pass the warning. Each save is dated later than the store it replaces, so one member's fast clock does not shut the others out; members still on 0.1.0 do not do this.

The record is kept per folder. A program running as you can delete it, though it cannot write a false one.

## Leaks

`cairn scan` and the end-of-task warning (`src/scan.ts`, `src/leaks.ts`) report names and places, never values.

**The record.** `leaks.json` holds, for each value that a task printed or that was found in git history: its name, the dates, where it was, which stores held it, and a fingerprint. The fingerprint is an HMAC-SHA256 of the name and value under a key derived from your private key, so the file does not let anyone test guesses. It tells Cairn that a value has been replaced without keeping the value. The record is not signed: a program running as you can delete it or change it, which loses or invents a reminder and gives away nothing. Running `cairn scan` again finds what is still in history.

**Checking a commit while unlocked.** Any program running as you can ask the unlocked process to do this, and could write a file of guesses to be told which one is right. So it answers only about values nobody could guess: 16 characters or more of random-looking text, on their own. An address with a password in it is looked for by the password alone, and only if that is random too. `cairn scan`, and the check when you type your passphrase, look for the rest.

**The check can be skipped,** with `git commit --no-verify`, by deleting the hook, or by a program that writes to git directly. It is there to catch mistakes, not an attacker.

## Hooks

Agent hooks and deny rules, where Cairn installs them, are a second layer and never the control. Research on hook-update attacks found that hooks can be poisoned and can run without the model seeing them. Nothing in Cairn's protection depends on a hook being present.

## Cryptography

Cairn writes no cryptography of its own. The age file format with post-quantum recipients only (`/age`) is built on Node's native ML-KEM and passes age's published post-quantum test vectors, and its header and payload handling pass the rest of age's suite (see [docs/post-quantum-plan.md](docs/post-quantum-plan.md) for what that does and does not cover). It has been checked in both directions against the real `age` program, version 1.4.0 (`scripts/interop.sh`). It has not had an independent review. The sealed store is that format with a small signed JSON document inside; `age -d` with your key still shows the values. The signatures use Node's Ed25519 and ML-DSA-65, with signing keys derived from your private key by HKDF-SHA256. How the signature is combined with age is Cairn's own design and is part of what needs review. The key file uses age's passphrase (scrypt) format and passes age's published vectors for it. See [docs/post-quantum-plan.md](docs/post-quantum-plan.md).
