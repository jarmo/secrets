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
secrets initialize --vault production
secrets add "my secret" --vault production
```

Enter `alice` when prompted for the vault owner during initialization, and enter her username and password when adding a secret.

See the [CLI README](https://github.com/jarmo/secrets-cli#readme) for setup, vault sharing, and administration. The [web README](https://github.com/jarmo/secrets-web#readme) explains browser access and account activation.

## Security and backups

Security depends on the cryptography, the host and filesystem permissions, and how credentials are handled. Back up both vault files **and** user-account data. Losing all authorized user credentials means losing access to the vault; there is no recovery mechanism.

For setups with separate web and synchronization service accounts, group access must be explicitly enabled using a **trusted** Unix group. Set the `users/` directory to mode `2770` (setgid, owner/group access only), and account and pending JSON files to `0660`. By default, the library still creates private `0700`/`0600` accounts. World-accessible account files and shared directories without setgid remain rejected. Existing encrypted vault files retain their group read/write permissions across atomic updates, but new vaults default to `0600`. Keep `.lock` files local: they are intentionally persistent filesystem locks and should be ignored by synchronization tools.

On Windows, use an NTFS directory with a private ACL for `UsersDir` (including `passkeys/`) and run CLI and web under the same Windows account. Account directories and files must be owned by that account, SYSTEM or local Administrators; allow access only to those principals. Configuration files may grant other principals read/execute access but not write, delete or permission-changing rights. The library rejects missing/NULL DACLs and unsupported allow-ACE types; it does not automatically rewrite existing ACLs. New account directories are created with a protected, inheritable private ACL. Account files and the passkey directory inherit their parent directory ACL and are checked before data is written. Vaults and lock files inherit the vault directory ACL; keep the directory and its parents trusted, because individual vault ACLs are not preserved during replacement. Windows multi-OS-user sharing and non-NTFS filesystems are not supported for private account storage.

Lock files are opened without following final-component symlinks or Windows reparse points, and the same descriptor is used for exclusive locking. New vault locks use `0640` on Unix; existing lock file modes are preserved. Keep the directories trusted: someone who can replace or unlink lock files can still defeat local serialization. Local locks do not coordinate writes across synchronization peers.

Membership resolution tolerates invalid unrelated account files, but still refuses to list, remove or destroy accounts when a vault recipient cannot be identified. The report-returning storage APIs expose skipped file warnings. `user.ScanAccounts` supports tolerant discovery; `user.LoadAll` remains strict. Explicit unknown-recipient recovery rotates the vault key and may revoke legitimate members whose account files are missing. See the [CLI recovery instructions](https://github.com/jarmo/secrets-cli#readme).

All vault members have equal access: they can read, edit and delete secrets and grant or revoke membership through the CLI, including membership of the creator. There is no owner role or administrator override. Never grant a vault to someone who must not be able to copy its contents.

Anyone who can write to `VaultsDir` or `UsersDir` (including a sync peer, backup operator or trusted group member) must be trusted with storage integrity. Version-2 vaults have no rollback protection or public-key pinning. An older valid vault can restore revoked membership, and a substituted user account or planted vault can redirect future secrets. Remove untrusted devices and their filesystem/sync write access before revoking credentials, and investigate unexpected account or vault changes. Do not resume synchronization from an unverified older copy. Local locks cannot prevent conflicting writes on different machines.

A leaked password alone can be changed, but a copied account file with its password or a decrypted identity private key remains usable against vaults that still authorize that key. Use the existing [CLI credential compromise recovery procedure](https://github.com/jarmo/secrets-cli#credential-compromise-and-recovery) to replace a compromised identity and rotate affected vault keys. Historical copies and already disclosed secrets cannot be revoked; rotate the actual passwords, tokens and keys at their issuing services.

Configuration files must not be writable by group or others (for example, `0644` or `0600`). Usernames are case-insensitive and stored in lowercase. Usernames ending in `.pending` are reserved. Before upgrading, migrate any such existing account: stop synchronization and use the previous client in an isolated, trusted environment to create a replacement account, copy its secrets into replacement vaults, and arrange new sharing as necessary. Do not merely rename the account JSON file. Verify access before retiring the old account and vaults.

## Optional web passkeys

WebAuthn PRF passkeys can independently unlock an existing account identity without changing the account JSON format or vault encryption. The library stores encrypted private-key wrappers and credential metadata in a separate `passkeys/` directory under the user directory; password-based CLI access and backups do not depend on this directory. Passkey enrollment and removal require the current password. Passkeys cannot reset a forgotten password, and there is no offline recovery mechanism. See the [web documentation](https://github.com/jarmo/secrets-web#passkeys) for setup, reminders and synchronization considerations.

**Password changes revoke all enrolled passkeys** for the current account record, across all origins. This applies to CLI and web. Existing pre-hardening passkeys must be enrolled again once after upgrading; ensure password access before upgrading all web instances. New passkey sidecars are scoped to both the origin/identity handle and account fingerprint, and old sidecars are ignored. Remove obsolete sidecars only after confirming current password/passkey access.

A password change does not rotate the X25519 identity or vault keys. Someone who already copied the private key, an old account file with its password, or a usable old passkey wrapper and PRF result may retain access. Restoring an old account file and its sidecars can restore old credentials. Treat storage/sync write access as trusted, and rotate exposed secrets after compromise.

## Legacy vaults

Legacy password-only vaults are no longer supported. If you still use them, stay on the latest [secrets-cli 7.x](https://github.com/jarmo/secrets-cli/releases) and [secrets-web 2.x](https://github.com/jarmo/secrets-web/releases). Back up and migrate all legacy vaults to user-only access with CLI 7.x before upgrading to CLI 8.x or web 3.x. See the [7.x migration guide](https://github.com/jarmo/secrets-cli/blob/v7.1.1/README.md#migrating-legacy-vaults). Existing user-only version-2 vaults do not need migration.

## Development

`make test` runs Go tests and `go vet`. Use `make race` for the Go race detector (requires CGO and a supported native compiler/platform), and `make vulncheck` for the pinned Go vulnerability scanner (requires network access to the module proxy and vulnerability database).

GitHub Actions runs tests, `go vet`, race-detector tests and `govulncheck` on pushes, pull requests and weekly. The workflow verifies the committed vendored dependency tree; when updating modules, run the usual `make` or `make test` and commit the regenerated vendor files. Dependabot proposes Go module and GitHub Actions updates; review them and regenerate vendor files if needed. CI has read-only repository permissions and does not publish releases.

```sh
git clone https://github.com/jarmo/secrets.git
cd secrets
make test
```

## Background Story

I've used [LastPass](https://www.lastpass.com/) and [mitro](http://www.mitro.co/) in the past to store my secrets, but didn't feel too secure with either of them due to security vulnerabilities and/or one of them being shut down. I've got enough of switching between different managers and decided to write my own. I did write a version of **secrets** in Ruby a few years ago, but decided to give Go a try due to its portability features and here's the result. I've also decided to use a cryptographic library called libsodium, which is secure and has an easy API for avoiding making stupid mistakes.

## Directory configuration

`storage/path` reads the optional `config.json` object with absolute `VaultsDir` and `UsersDir` paths. `UsersDirectory(configPath)` returns an empty string if no override is configured; callers retain their default user directory. `VaultsDirectory(configPath)` resolves the configured vault directory or the XDG default. `Vaults` discovers regular visible `.json` files with their names and paths, `VaultNames` returns just their names, `Get` resolves a name to an existing file, `NewVaultPath` resolves a new named vault, and `VaultPaths` provides strict discovery for user destruction. Configuration is never written by the library.

The old array-based configuration and `Vaults` property are no longer accepted. See the [CLI configuration migration guide](https://github.com/jarmo/secrets-cli#migrating-configuration-from-cli-7x--web-2x) for upgrading from CLI 7.x and web 2.x. This changes discovery only, not the encryption format of user-only version-2 vaults.
