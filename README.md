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
git-secret-scanner --history --range origin/main..HEAD   # only these commits (for CI)
git-secret-scanner --install-hook   # write a pre-commit hook that runs --staged
git-secret-scanner --format json    # or sarif, for CI and GitHub code scanning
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

## Demo videos

Three 20-second videos in [`brag-output/`](brag-output/) show the main uses.
Click a picture to play the video.

| Pre-commit hook | History scan | Baseline and CI |
| --- | --- | --- |
| [![Pre-commit hook video](brag-output/1-pre-commit-hook/brag.jpg)](https://hughdbrown.github.io/git-secret-scanner/brag-output/1-pre-commit-hook/brag.mp4) | [![History scan video](brag-output/2-history/brag.jpg)](https://hughdbrown.github.io/git-secret-scanner/brag-output/2-history/brag.mp4) | [![Baseline and CI video](brag-output/3-baseline-ci/brag.jpg)](https://hughdbrown.github.io/git-secret-scanner/brag-output/3-baseline-ci/brag.mp4) |
| `--install-hook` blocks a commit that contains a secret | `--history` finds a secret that was committed and later deleted | `--write-baseline` accepts old findings so CI reports only new ones |

Music: Sascha Ende, ende.app (CC BY 4.0).

## Silencing false positives

- Values containing `example`, `placeholder`, `changeme`, `${...}`, `<...>` and
  similar are ignored, as are files ending in `.example`, `.sample` or `.template`.
- Put `secret-scanner:allow` (or `gitleaks:allow`) on a line to skip that line.
- List path regexes, one per line, in `.secret-scanner-ignore` to skip whole files:

  ```
  # test data
  ^tests/fixtures/
  ```

## Adopting it on an existing repository

```sh
git-secret-scanner --write-baseline            # or with --history
git add .secret-scanner-baseline
```

This records a fingerprint of every current finding (never the secret itself).
Later scans report only findings that are not in the baseline. A fingerprint
covers the rule, the file and the secret, so an accepted secret stays accepted
when it moves to another line, and a new secret in the same file is still
reported. Use the same mode to write the baseline as you use to scan.

## Limits

- The generic `password/secret/token = value` rule only reports values that
  contain a digit and look random, so a word-only password is missed. Files
  that exist to hold credentials (`.env`, `.npmrc`, `*.tfvars`...) are the
  exception: there any non-placeholder value is reported.
- A secret split across lines is missed, except private keys (the header is enough).
- Binary files are skipped.

## Credits

Most provider patterns are adapted from the default configuration of
[Gitleaks](https://github.com/gitleaks/gitleaks) (MIT licence, © Zachary Rice).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT), at your option.
