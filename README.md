# Pgen: Password Vault CLI

Pgen is a command-line password vault written in Rust. Each account has one vault. Entries are encrypted with a key derived from the master password, so the file on disk holds only ciphertext and the identifiers needed to find it.

> **Status: early development.** The core create, read, update, and session flow works. Several planned features are not built yet, and the code has not been tested. Do not use it to store real credentials yet.

---

## Features

### Built

| Feature | Command | Notes |
|---|---|---|
| Create a vault | `Pgen create-vault` | One vault per email. Refuses a duplicate email. |
| Sign up or log in | `Pgen start-vault` | Prompts for sign-up (Y) or login (N). Creates a session on success. |
| Session handling | (used by every command below) | Stored in the OS keyring, signed with HMAC. 30-minute idle timeout, 8-hour cap. |
| Skip login if already logged in | `Pgen start-vault` | Prints "Already logged in" while a valid session exists. |
| Add an entry | `Pgen write` | Needs a session and the master password. Entry content, a secret question, and its answer are encrypted. |
| List entry titles | `Pgen list` | Needs a session only. Shows titles, never content. |
| Read an entry | `Pgen read` | Needs a session, the master password, and the secret answer. |
| Update an entry | `Pgen update` | Needs a session, the master password, and the secret answer. Title and content can be changed independently. |
| Random password | (sign-up option R) | 16 characters, with at least one uppercase, lowercase, digit, and special character. |
| Secret questions | (write, read, update) | Three fixed questions. The answer is checked before content is shown or changed. |
| Atomic save | (automatic) | `data.json` is written to a temporary file and then renamed into place. |

### Not built yet

| Feature | Notes |
|---|---|
| Delete an entry | Needs the secret answer. Planned: an extra confirmation step. |
| Delete a vault | Planned: master password plus typed confirmation. Must also clear the session and remove the remote copy. |
| Log out | Planned command that calls `clear_session`. The function exists but no command uses it. |
| Upload to Supabase | Planned: upload only encrypted data, with Row Level Security on the server. |
| Forgotten master password recovery | Undecided. Options are a recovery key shown at creation, or a second recovery method. |
| 24-hour rule for update and delete | Planned. Needs an `updated_at` timestamp on each entry, which does not exist yet. |
| Hidden password input | The prompt echoes what you type. `rpassword` is the planned fix. |
| Password strength check | The sign-up prompt describes the rules, but they are not enforced. |
| Sharing with other users | Planned, as shown in the architecture diagram: X25519 public-key sharing, a public key directory, and a relay server. The server only stores encrypted data and relays messages. |
| Associated data (AAD) binding | Planned: bind each ciphertext to its vault and entry ID, so it can't be moved elsewhere. Not used yet. |
| Zeroizing keys in memory | Planned with the `zeroize` crate. |
| Stored Argon2 parameters | Planned: save the KDF settings with each vault, so they can change later. |
| Tests | None yet. |

---

## Requirements

- Rust (edition 2024, so a recent stable toolchain)
- Windows: Credential Manager (used through the `keyring` crate)
- Linux or macOS: see the [keyring notes](#keyring-support) below

## Build and install

```bash
git clone <repo-url>
cd <repo-folder>
cargo build
```

To run the binary from anywhere:

```bash
cargo install --path .
```

The binary is named after the package, `Pgen`. During development, you can run it with `cargo run -- <command>`.

---

## Usage

Every command below is run as `Pgen <command>`.

| Command | Session | Master password | Secret answer | What it does |
|---|---|---|---|---|
| `create-vault -n <name> -e <email> -p <password>` | No | Sets it | No | Creates a vault. Refuses if the email already has one. |
| `start-vault` | No | Yes (login) | No | Logs in or signs up, then starts a session. |
| `list` | Yes | No | No | Lists entry titles. |
| `write` | Yes | Yes | Sets one | Adds an entry. |
| `read` | Yes | Yes | Yes | Shows one entry's content. |
| `update` | Yes | Yes | Yes | Changes one entry's title or content. |

Example session:

```text
PS> Pgen start-vault
Hello User. Are you new here? If YES click (Y), if NO click (N)
(Y)/(N): n
Loading validation...
Enter your email (or q to cancel): you@example.com
Enter your password: ********
Account login successful: welcome back <name>, id <vault-id>
Session active for 30 minutes.

PS> Pgen list
  - Gmail account
  - Bank app

PS> Pgen read
  1. Gmail account
  2. Bank app
Choose an entry number: 1
Master password: ********
Secret question: What is the name of the town you were born in?
Answer: ********

<entry content>
```

**Notes on the flow**

- `write`, `read`, and `update` check the session before they ask for anything else.
- Entries are selected by number from the list, not by ID.
- The session only identifies the vault. Decryption always needs the master password.

---

## How it works

### Data model

All vaults are stored in `data.json` in the folder where the command is run. The structure is:

```text
Vault
├── vault_profile   name, email, vault_id
├── metadata        encrypted "vault-verifier" value, used to check the password
└── content[]       one entry per item
    ├── id
    ├── title       stored in plain text
    ├── metadata            encrypted entry content
    ├── secret_question     encrypted question text
    └── secret_answer       encrypted answer
```

Each encrypted field holds its own `nonce_bytes`, `cipher_text`, and `salt`.

**Plain text in `data.json`:** name, email, vault ID, entry IDs, and entry titles. Everything else is encrypted.

### Encryption

- **Key derivation:** Argon2id, with the library's default parameters, using a random 16-byte salt per field.
- **Cipher:** AES-256-GCM, with a random 12-byte nonce per encryption. GCM's authentication tag means a wrong password or a modified ciphertext fails to decrypt.
- **Password check:** the vault stores an encrypted known value. Login succeeds only if it decrypts.

### Sessions

- A session records the vault ID, a random 32-byte token, and two timestamps.
- The session is stored in the OS keyring under service `pgen`, user `active-session`.
- The record is signed with HMAC-SHA256. The signing key is also stored in the keyring, under user `session-signing-key`. A record whose signature doesn't match is deleted.
- A lock file, `session.lock`, in the app's config folder (`%APPDATA%\pgen` on Windows) serializes access between concurrent commands. It contains nothing secret.
- Idle timeout: 30 minutes, extended each time a session is checked. Hard cap: 8 hours from login.

### Keyring support

The `Cargo.toml` enables only the `windows-native` feature. On Linux and macOS, the keyring crate needs its own feature (`linux-native` or `apple-native`). Without a platform feature, the crate uses a mock store that saves nothing, so sessions won't persist.

---

## Security model

**What the session protects:** reading the list of entry titles. Nothing else. A session never decrypts anything.

**What the master password protects:** decrypting and changing any entry. It is checked each time.

**What the secret answer protects:** reading or changing one specific entry. It is checked on top of the master password.

**What this does not protect against:**

- Anything running as your OS user can read the keyring and the signing key, and can create a valid session.
- Someone with access to `data.json` can see names, emails, and entry titles, and can try offline guesses against the master password. Argon2 slows this down but doesn't prevent it.
- There is no server, so sessions can't be revoked from another device.
- The master password can't be recovered. If it's forgotten, the vault can't be decrypted.

---

## Known issues

- **`data.json` may be committed to git.** The `.gitignore` contains `.json`, which only matches a file named exactly `.json`. Change it to `data.json` (and `*.json.tmp`) before committing. If the file is already in history, remove it with `git rm --cached data.json` and consider rewriting history, since it contains plain-text names and emails.
- **`create-vault` takes the password as a command-line argument.** It can end up in shell history and process lists.
- **Password input is echoed to the screen.**
- **The sign-up password rules are not enforced.**
- **Argon2 runs once per field.** Reading or updating an entry runs it several times, so those commands are slow.
- **Read and update verify the password twice:** once to show the question, and once more to read or change the entry.
- **No tests.** The session expiry, signature checks, and encrypt/decrypt round trips have not been run automatically.
- **`phc` dependency is unused** in `Cargo.toml`, and `src/Testing the random crate` is a scratch file, not part of the build.

---

## Project structure

```text
.
├── Cargo.toml
├── .gitignore
└── src/
    ├── main.rs        command definitions and command handlers
    ├── entries.rs     entry operations: create, list, read, update
    ├── login.rs       storage (data.json), sign-up, login, prompts
    ├── hasher.rs      Argon2id key derivation and AES-256-GCM encryption
    ├── sessions.rs    session creation, verification, expiry, keyring storage
    ├── structs.rs     Vault, Content, Profile, Encryption_data, secret questions
    └── generate.rs    random password and ID generation
```

---

## Roadmap

1. Delete entry (with the secret answer).
2. Log out command.
3. Delete vault, including clearing the session.
4. Hidden password input.
5. Cross-platform keyring features.
6. Upload to Supabase, with encrypted data only and Row Level Security.
7. Recovery for a forgotten master password (decision needed).
8. Entry timestamps, and the 24-hour rule for update and delete.
9. Associated data binding for ciphertexts.
10. Tests for encryption round trips, login failure, session expiry, and tampering.
11. Secure sharing with other users (X25519 key exchange, public key directory, relay).

---

## Contributing

This is a personal project in active development. Issues and suggestions are welcome. Please do not include real vault files, emails, or passwords in issues or pull requests.

## License

TBD.
