# git-secret-scanner

Finds secrets in a git repository before they are pushed: private keys, LLM and
cloud API keys, registry tokens, database URIs with passwords, and files such as
`.env` or `id_rsa` that should not be committed at all.

## Install

```sh
cargo install --path .
```

## Use

```sh
git-secret-scanner              # working tree: tracked files plus untracked, non-ignored files
git-secret-scanner src/ a.toml  # only these paths
git-secret-scanner --staged     # only what is staged for the next commit
git-secret-scanner --history    # every line ever added, in every commit on every ref
git-secret-scanner --install-hook   # write a pre-commit hook that runs --staged
```

Run it from the repository root. In a subdirectory it scans only that subdirectory.

Output is one finding per line, with the secret redacted:

```
src/config.rs:12: github-token: ghp_… (40 chars)
.env: sensitive-file
3f9c2ab:old/settings.py:4: generic-secret: hunt… (16 chars)
```

Exit code: `0` clean, `1` secrets found, `2` error.

`--history` matters because a secret that was committed and later deleted is
still in the history. If it reports one, rotate the secret; rewriting history is
not enough once it has been pushed.

## Silencing false positives

- Values containing `example`, `placeholder`, `changeme`, `${...}`, `<...>` and
  similar are ignored, as are files ending in `.example`, `.sample` or `.template`.
- Put `secret-scanner:allow` (or `gitleaks:allow`) on a line to skip that line.
- List path regexes, one per line, in `.secret-scanner-ignore` to skip whole files:

  ```
  # test data
  ^tests/fixtures/
  ```

## Limits

- The generic `password/secret/token = value` rule only reports values that
  contain a digit and look random, so a word-only password is missed.
- A secret split across lines is missed, except private keys (the header is enough).
- Binary files are skipped.
