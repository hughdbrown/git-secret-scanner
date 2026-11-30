mod rules;

use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use regex::Regex;

use rules::{Rule, is_fixture, rules, scan_line, sensitive_file};

const IGNORE_FILE: &str = ".secret-scanner-ignore";

/// Scan a git repository for secrets before they are pushed.
///
/// Exits 0 when clean, 1 when secrets are found, 2 on error.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Scan only staged changes (use this in a pre-commit hook)
    #[arg(long, conflicts_with = "history")]
    staged: bool,

    /// Scan every line ever added, in every commit on every ref
    #[arg(long)]
    history: bool,

    /// Install a pre-commit hook that runs `git-secret-scanner --staged`
    #[arg(long, conflicts_with_all = ["staged", "history", "paths"])]
    install_hook: bool,

    /// Limit the scan to these files or directories
    paths: Vec<OsString>,
}

struct Scanner {
    rules: Vec<Rule>,
    ignore: Vec<Regex>,
    findings: Vec<String>,
}

impl Scanner {
    fn new() -> Result<Self> {
        let ignore = match fs::read_to_string(IGNORE_FILE) {
            Ok(text) => text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| Regex::new(l).with_context(|| format!("bad regex in {IGNORE_FILE}: {l}")))
                .collect::<Result<Vec<_>>>()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).context(format!("reading {IGNORE_FILE}")),
        };
        Ok(Self {
            rules: rules(),
            ignore,
            findings: Vec::new(),
        })
    }

    fn report(&mut self, finding: String) {
        println!("{finding}");
        self.findings.push(finding);
    }

    fn skipped(&self, path: &str) -> bool {
        is_fixture(path) || self.ignore.iter().any(|re| re.is_match(path))
    }

    fn check_name(&mut self, prefix: &str, path: &str) {
        if sensitive_file(path) {
            self.report(format!("{prefix}{path}: sensitive-file"));
        }
    }

    fn check_line(&mut self, prefix: &str, path: &str, number: usize, line: &str) {
        for (rule, redacted) in scan_line(&self.rules, line) {
            self.report(format!("{prefix}{path}:{number}: {rule}: {redacted}"));
        }
    }

    /// Scan the working tree: tracked files plus untracked files that are not gitignored.
    fn worktree(&mut self, paths: &[OsString]) -> Result<()> {
        let out = git(&["ls-files", "-co", "--exclude-standard", "-z"], paths)
            .output()
            .context("running git ls-files")?;
        ensure!(out.status.success(), "git ls-files failed");
        for raw in out.stdout.split(|&b| b == 0).filter(|p| !p.is_empty()) {
            let Ok(path) = std::str::from_utf8(raw) else {
                eprintln!(
                    "warning: skipping non-UTF-8 path {}",
                    String::from_utf8_lossy(raw)
                );
                continue;
            };
            if self.skipped(path) {
                continue;
            }
            self.check_name("", path);
            let bytes = match fs::read(path) {
                Ok(bytes) => bytes,
                // Tracked but deleted from the working tree.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    eprintln!("warning: cannot read {path}: {e}");
                    continue;
                }
            };
            // Same binary heuristic as git: a NUL in the first 8000 bytes.
            if bytes[..bytes.len().min(8000)].contains(&0) {
                continue;
            }
            for (i, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
                self.check_line("", path, i + 1, line);
            }
        }
        Ok(())
    }

    /// Run a git command that emits a `-U0` patch and scan the added lines.
    fn patch(&mut self, args: &[&str], paths: &[OsString]) -> Result<()> {
        let mut child = git(args, paths).spawn().context("running git")?;
        let stdout = child.stdout.take().context("capturing git output")?;
        self.diff(BufReader::new(stdout))?;
        ensure!(child.wait()?.success(), "git {} failed", args[0]);
        Ok(())
    }

    fn diff(&mut self, mut reader: impl BufRead) -> Result<()> {
        let mut commit = String::new();
        let mut path: Option<String> = None;
        let mut number = 0usize;
        // Content lines always start with '+', '-', ' ' or '\', so only "+++ " is
        // ambiguous with a file header; `in_header` disambiguates it.
        let mut in_header = true;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            if reader
                .read_until(b'\n', &mut buf)
                .context("reading git output")?
                == 0
            {
                return Ok(());
            }
            let line = String::from_utf8_lossy(&buf);
            let line = line.trim_end_matches(['\n', '\r']);
            if let Some(hash) = line.strip_prefix("commit ") {
                commit = format!("{hash}:");
                in_header = true;
            } else if line.starts_with("diff --git ") {
                path = None;
                in_header = true;
            } else if line.starts_with("@@ ") {
                // "@@ -a,b +c,d @@": c is the first new line number.
                number = line
                    .split(' ')
                    .nth(2)
                    .and_then(|new| new.trim_start_matches('+').split(',').next())
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
                in_header = false;
            } else if in_header {
                if let Some(p) = line.strip_prefix("+++ b/") {
                    let p = p.trim_end_matches('\t');
                    if !self.skipped(p) {
                        self.check_name(&commit, p);
                        path = Some(p.to_string());
                    }
                }
            } else if let Some(p) = &path {
                if let Some(added) = line.strip_prefix('+') {
                    self.check_line(&commit, p, number, added);
                    number += 1;
                } else if line.starts_with(' ') {
                    number += 1;
                }
            }
        }
    }
}

fn git(args: &[&str], paths: &[OsString]) -> Command {
    let mut command = Command::new("git");
    command
        .args(["-c", "core.quotePath=false"])
        .args(args)
        .arg("--")
        .args(paths)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    command
}

// Fixed prefixes and no external diff driver, so user git config cannot change the format.
const PATCH_FLAGS: [&str; 6] = [
    "-U0",
    "--no-color",
    "--no-ext-diff",
    "--relative",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];

fn install_hook() -> Result<()> {
    // Ask git for the hooks directory so core.hooksPath and worktrees are respected.
    let out = Command::new("git")
        .args(["rev-parse", "--git-path", "hooks"])
        .stderr(Stdio::inherit())
        .output()
        .context("running git rev-parse")?;
    ensure!(out.status.success(), "git rev-parse failed");
    let hooks = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim_end());
    fs::create_dir_all(&hooks).with_context(|| format!("creating {}", hooks.display()))?;
    let hook = hooks.join("pre-commit");
    let mut options = fs::OpenOptions::new();
    // create_new: never overwrite a hook the user already has.
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o755);
    options
        .open(&hook)
        .and_then(|mut file| file.write_all(b"#!/bin/sh\nexec git-secret-scanner --staged\n"))
        .with_context(|| {
            format!(
                "writing {} (add the scanner to an existing hook by hand)",
                hook.display()
            )
        })?;
    println!("installed {}", hook.display());
    Ok(())
}

fn run(cli: &Cli) -> Result<usize> {
    if cli.install_hook {
        install_hook()?;
        return Ok(0);
    }
    let mut scanner = Scanner::new()?;
    if cli.staged {
        let args = [
            &["diff", "--cached", "--diff-filter=ACMR"],
            &PATCH_FLAGS[..],
        ]
        .concat();
        scanner.patch(&args, &cli.paths)?;
    } else if cli.history {
        let args = [
            &["log", "--all", "-p", "--format=commit %h"],
            &PATCH_FLAGS[..],
        ]
        .concat();
        scanner.patch(&args, &cli.paths)?;
    } else {
        scanner.worktree(&cli.paths)?;
    }
    Ok(scanner.findings.len())
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(n) => {
            eprintln!("{n} potential secret(s) found");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::tests::fake;

    #[test]
    fn diff_reports_commit_path_and_line() {
        let token = format!("ghp_{}", fake(36));
        let patch = format!(
            "commit abc1234\n\
             diff --git a/src/a.rs b/src/a.rs\n\
             --- a/src/a.rs\n\
             +++ b/src/a.rs\n\
             @@ -1 +1 @@\n\
             -old\n\
             +new\n\
             @@ -9,0 +10,2 @@ fn context()\n\
             +let x = 1;\n\
             +let k = \"{token}\";\n\
             diff --git a/.env b/.env\n\
             --- /dev/null\n\
             +++ b/.env\n\
             @@ -0,0 +1 @@\n\
             ++++ b/id_rsa\n\
             diff --git a/.env.example b/.env.example\n\
             --- /dev/null\n\
             +++ b/.env.example\n\
             @@ -0,0 +1 @@\n\
             +KEY={token}\n"
        );
        let mut scanner = Scanner {
            rules: rules(),
            ignore: Vec::new(),
            findings: Vec::new(),
        };
        scanner.diff(patch.as_bytes()).unwrap();
        assert_eq!(
            scanner.findings,
            [
                "abc1234:src/a.rs:11: github-token: ghp_… (40 chars)",
                "abc1234:.env: sensitive-file",
            ]
        );
    }
}
