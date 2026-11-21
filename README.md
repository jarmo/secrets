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
secrets initialize --path /path/to/production.json --alias production --user alice
secrets add "my secret" --alias production --user alice
```

See the [CLI README](https://github.com/jarmo/secrets-cli#readme) for setup, vault sharing, and administration. The [web README](https://github.com/jarmo/secrets-web#readme) explains browser access and account activation.

## Security and backups

Security depends on the cryptography, the host and filesystem permissions, and how credentials are handled. Back up both vault files **and** user-account data. Losing all authorized user credentials means losing access to the vault; there is no recovery mechanism.

## Development

```sh
git clone https://github.com/jarmo/secrets.git
cd secrets
make test
```

## Background Story

I've used [LastPass](https://www.lastpass.com/) and [mitro](http://www.mitro.co/) in the past to store my secrets, but didn't feel too secure with either of them due to security vulnerabilities and/or one of them being shut down. I've got enough of switching between different managers and decided to write my own. I did write a version of **secrets** in Ruby a few years ago, but decided to give Go a try due to its portability features and here's the result. I've also decided to use a cryptographic library called libsodium, which is secure and has an easy API for avoiding making stupid mistakes.
