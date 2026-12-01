# Brag Plan: git-secret-scanner (3 videos, one shared template)

## What is this app?
A Rust CLI that finds secrets in a git repository before they are pushed: staged changes, the working tree, or every line ever added in history.

## The angle
No UI, so the terminal *is* the product. Each video is one real terminal session (output captured from the v1.1.1 binary in a throwaway repo with generated fake values) answering one "why would I want this" question:

| # | Dir | Question | Flow |
|---|---|---|---|
| 1 | `1-pre-commit-hook/` | Will it stop me leaking a key? | `--install-hook` → `git commit` → 3 findings, commit blocked (exit 1) |
| 2 | `2-history/` | I deleted the secret. Am I safe? | plain scan: exit 0 → `--history`: same 3 secrets at `336c504` |
| 3 | `3-baseline-ci/` | Can I adopt it on an old repo / in CI? | `--write-baseline` → rescan: exit 0 → `--range … --format sarif` |

## Hooks (first 3s)
1. "One commit is all it takes" / "to leak a key."
2. "You deleted the secret." / "Git kept it."
3. "Old repo, old findings." / "Only flag what's new."

## Outro (all three)
`git-secret-scanner` / "Finds secrets in a git repository before they are pushed." / `cargo install --path .`

## Tone
- Preset: polished. Creative direction: dry terminal demo, the output is the punchline.
- Interpretation: one terminal held on screen ~13s while it works; captions quote the README; no jokes the tool didn't earn.

## Format: landscape 1920x1080. Duration: 20s each.

## Visual identity (no project CSS; terminal look)
- Background #0d1117, text #e6edf3, findings #ff7b72, clean #3fb950, prompt #d29922
- Display: Inter 900. Terminal/body: JetBrains Mono.
- Strongest visual: the redacted finding line `src/config.rs:2: github-token: ghp_… (40 chars)`.

## Audio direction
- Role: low warm bed, sparse accents. Music: vol-9 (v1), vol-11 (v2), vol-12 (v3) at 0.3, fade out over the last 1.5s.
- Music cue guidance (bundled presets): v1 lock payoff at 10.54, caption at 12.65; v2 lock hook line 2 at 1.60, payoff at 9.50; v3 lock payoff at 9.29, last command on the beat at 12.02. Finding lines ride the beat grid, then hold as a set.
- Audio-reactive treatment: none (a terminal that pulses reads as fake).
- SFX: key ticks while commands type, one soft impact on the payoff, one bell on the logo.

## Storyboard (shared shape)
### Scene 1 — Hook — 3s
Two lines of large type; line 2 in the finding red. Transition: blur swap.
### Scene 2 — Terminal session — 13s
Commands type character by character; output lines arrive one by one; an exit-code badge lands in the title bar; one caption at a time under the window (each held ≥0.3s/word). Transition: terminal recedes.
### Scene 3 — Outro — 4s
Name, README tagline, install command.

Stand-ins: repo, file names and values are fictional; secrets appear only as the tool's own redacted output.
