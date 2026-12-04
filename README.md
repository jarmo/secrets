# secrets

**secrets** is a simple, self-hosted secrets manager written in [Go](https://go.dev/), following the UNIX philosophy of doing one thing well.

## Features

* Stores passwords, recovery codes, notes, private keys and other secrets encrypted at rest.
* Supports multiple vaults and users. Each user has one password and can access any vault they have been granted access to.
* Uses authenticated encryption and [Argon2id](https://www.rfc-editor.org/rfc/rfc9106.html) for password-based key protection.
* Keeps vault files under your control; no cloud service is required.
* Can be used through the [CLI](https://github.com/jarmo/secrets-cli), the [self-hosted web app](https://github.com/jarmo/secrets-web), or directly as a Go library.

## Non-goals

* No password autofill, browser extension or mobile app.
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

All vault members have equal privileges: they can read, edit and delete secrets and grant or revoke access using the CLI. There is no administrator override. Only share vaults with people you trust.

Protect your host, configuration and storage directories. Anyone with write access to account or vault files must be trusted: replacing these files or restoring older copies can undermine access control. Back up both vault files and user-account data, and protect the backups. Revocation cannot invalidate previously copied secrets or historical vault copies.

On Unix, account directories and files are private by default (`0700` and `0600`). To share account storage between trusted OS users, use a dedicated group, a setgid user directory (`2770`) and group-accessible account files (`0660`). Never make account data publicly accessible. Configuration files must not be writable by group or others.

On Windows, use private NTFS directories and run CLI and web under the same Windows account. Account data must be owned by and accessible only to the running account, SYSTEM or local Administrators. Configuration files may be readable by others but must not be writable by them. Protect the vault directory itself as well as its files.

Changing a password revokes enrolled web passkeys but does not replace the underlying identity key. For suspected key compromise, see the [CLI credential recovery guide](https://github.com/jarmo/secrets-cli#credential-compromise-and-recovery).

## Optional web passkeys

The web app supports [WebAuthn PRF](https://github.com/jarmo/secrets-web#passkeys) passkeys. A compatible passkey can unlock an account without entering its password, but it cannot reset a forgotten password. Keep a safe copy of your password.

## Development

Install the Go version specified in `.tool-versions`:

```sh
git clone https://github.com/jarmo/secrets.git
cd secrets
make test
```

`make test` runs Go tests and `go vet`. Use `make race` for race detection (requires CGO and a compatible C compiler) and `make vulncheck` for vulnerability scanning (requires network access). When changing dependencies, commit the regenerated vendor files.

## Post-quantum vault encryption

New accounts use a hybrid X25519 and ML-KEM-1024 identity (account format
2), and new vaults use hybrid key wrapping (vault format 3). The wrapping
key combines both shared secrets and binds the recipient keys and
encapsulation ciphertexts. Vault contents and password-protected identities
continue to use authenticated symmetric encryption and Argon2id for password
key derivation.

Clients can call `user.Authenticate` to upgrade a format-1 account on a
successful password login. It preserves the classical identity and adds an
independently generated ML-KEM key. `storage.ReadForUserWithMigration` attempts
to migrate accessible format-2 vaults when opened. `storage.MigrateVault`
reports the result of an explicit migration. A shared vault is upgraded only
when all original recipients resolve to upgraded accounts. Migration rotates
its random data key, re-encrypts the contents, and saves all hybrid wrappers
atomically; it never silently drops recipients or retains classical-only
wrappers in a hybrid vault. A legacy account cannot be added to a hybrid
vault or used to initialize a new vault until upgraded.

Before migration, upgrade all clients and make a protected backup of the
account and vault directories. With replicated storage, perform migration on
one writer at a time and synchronize account changes before migrating vaults
on another host. File locks are local, not distributed, and conflicting or
rolled-back records are not automatically reconciled. Treat the public account
directory as trusted, as for classical sharing. Legacy backups remain
vulnerable to future attacks on X25519; rotate sensitive stored credentials
if old copies might have been exposed. This upgrade protects vault encryption
at rest, not all authentication signatures or network protocols.
