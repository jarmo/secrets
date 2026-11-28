# secrets

**secrets** is a simple, self-hosted secrets manager written in [Go](https://go.dev/), following the UNIX philosophy of doing one thing well.

## Features

* Stores passwords, recovery codes, notes, private keys and other secrets encrypted at rest.
* Supports multiple vaults and users. Each user has one password and can access any vault they have been granted access to.
* Uses authenticated encryption and [Argon2id](https://www.rfc-editor.org/rfc/rfc9106.html) for password-based key protection.
* Keeps vault files under your control; no cloud service is required.
* Can be used through the [CLI](https://github.com/jarmo/secrets-cli), the [self-hosted web app](https://github.com/jarmo/secrets-web), or directly as a Go library.

## Non-goals

* No built-in cloud synchronization, password autofill, browser extension or mobile app.
* No password recovery or backdoor. If nobody retains credentials that can unlock a vault, access to it is lost.
* No password generation; use a dedicated password generator if needed.

## Getting started

Users must be created and activated before they can access a vault. The CLI can do everything without the web app:

```sh
secrets user-create alice
secrets user-activate alice
secrets initialize --path /path/to/production.json --alias production
secrets add "my secret" --alias production
```

Enter `alice` when prompted for the vault owner during initialization, and enter her username and password when adding a secret.

See the [CLI README](https://github.com/jarmo/secrets-cli#readme) for setup, vault sharing, and administration. The [web README](https://github.com/jarmo/secrets-web#readme) explains browser access and account activation.

## Security and backups

Security depends on the cryptography, the host and filesystem permissions, and how credentials are handled. Back up both vault files **and** user-account data. Losing all authorized user credentials means losing access to the vault; there is no recovery mechanism.

For setups with separate web and synchronization service accounts, group access must be explicitly enabled using a **trusted** Unix group. Set the `users/` directory to mode `2770` (setgid, owner/group access only), and account and pending JSON files to `0660`. By default, the library still creates private `0700`/`0600` accounts. World-accessible account files and shared directories without setgid remain rejected. Existing encrypted vault files retain their group read/write permissions across atomic updates, but new vaults default to `0600`. Keep `.lock` files local: they are intentionally persistent filesystem locks and should be ignored by synchronization tools.

## Legacy vaults

Legacy password-only vaults are no longer supported. If you still use them, stay on the latest [secrets-cli 7.x](https://github.com/jarmo/secrets-cli/releases) and [secrets-web 2.x](https://github.com/jarmo/secrets-web/releases). Back up and migrate all legacy vaults to user-only access with CLI 7.x before upgrading to CLI 8.x or web 3.x. See the [7.x migration guide](https://github.com/jarmo/secrets-cli/blob/v7.1.1/README.md#migrating-legacy-vaults). Existing user-only version-2 vaults do not need migration.

## Development

```sh
git clone https://github.com/jarmo/secrets.git
cd secrets
make test
```

## Background Story

I've used [LastPass](https://www.lastpass.com/) and [mitro](http://www.mitro.co/) in the past to store my secrets, but didn't feel too secure with either of them due to security vulnerabilities and/or one of them being shut down. I've got enough of switching between different managers and decided to write my own. I did write a version of **secrets** in Ruby a few years ago, but decided to give Go a try due to its portability features and here's the result. I've also decided to use a cryptographic library called libsodium, which is secure and has an easy API for avoiding making stupid mistakes.

## User directory configuration

`storage/path` accepts the existing JSON array of `{ "Path", "Alias" }` entries and a new object containing `"UsersDir"` (an absolute account-directory path) and `"Vaults"` (the same array). `UsersDirectory(configPath)` returns an empty string if no override is configured; callers retain their existing defaults. The library writes the new object format on the next vault configuration update, without rewriting files on reads. The CLI and web `--users-dir` flags override this setting.
