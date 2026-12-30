# secretscan

[![ci](https://github.com/Ramoniswack/secretscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Ramoniswack/secretscan/actions/workflows/ci.yml)

A fast, dependency-light Rust CLI that catches leaked API keys, tokens and
private keys **before** they reach a remote. Once a secret is pushed it has to
be rotated; this tool stops it at your machine.

```text
$ secretscan
src/config.js:12:15  github-token         ghp_************
.env.local:3:10      generic-secret       Tq8#************
scanned 214 files, 2 possible secrets
```

## Features

- Detects AWS, GitHub, Slack, Stripe, Google, OpenAI and Anthropic keys,
  JWTs and private key blocks (`secretscan --rules` lists them all)
- Catches generic `password = "..."` assignments, using Shannon entropy and
  placeholder filtering to keep false positives low
- Masks secrets in its own output, so CI logs never leak them (`--show` to reveal)
- Skips binaries, files over 2 MiB and folders like `.git`, `node_modules`, `target`, `.venv`
- `--staged` scans exactly what the next commit will contain (the git index)
- `--json` output for scripts and CI
- Exit codes: `0` clean, `1` secrets found, `2` error

## Install

```sh
cargo install --git https://github.com/Ramoniswack/secretscan
```

## Usage

```sh
secretscan                 # scan the current folder
secretscan path/to/project # scan another folder or a single file
secretscan --staged        # scan only staged changes
secretscan --json .        # machine-readable output
```

### As a git pre-commit hook

Create `.git/hooks/pre-commit` (and make it executable on macOS/Linux):

```sh
#!/bin/sh
exec secretscan --staged
```

Any commit that would add a secret is blocked, with the file and line shown.

### Silencing false positives

Add a comment containing `secretscan:ignore` on the line:

```js
const sample = "not-a-real-key-just-docs"; // secretscan:ignore
```

Or list paths in a `.secretscanignore` file at the scan root:

```gitignore
# test fixtures
tests/fixtures/
*.lock
docs/**/*.md
```

`*` matches within one folder, `**` across folders, a trailing `/` ignores a
whole folder, and a pattern without `/` matches that file name anywhere.

## How it works

1. Walk the tree, skipping dependency folders, binaries (NUL byte in the
   first 8 KiB, like git) and large files.
2. Run each line through the provider-specific regexes; when two detectors
   overlap, the more specific one wins (an Anthropic key is not also reported
   as OpenAI).
3. Check keyword assignments for high-entropy values that are not templates
   (`${VAR}`, `{{ var }}`) or placeholders (`changeme`, `your-key`, ...).

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

Test fixtures build fake credentials at runtime, so this repository never
contains a string that looks like a real secret.

## License

MIT
