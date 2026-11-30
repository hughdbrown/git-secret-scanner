mod rules;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use regex::Regex;
use serde_json::{Value, json};

use rules::{Rule, is_fixture, redact, rules, scan_line, sensitive_file};

const IGNORE_FILE: &str = ".secret-scanner-ignore";
const BASELINE_FILE: &str = ".secret-scanner-baseline";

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

    /// With --history, scan only these commits, e.g. `origin/main..HEAD`
    #[arg(long, value_name = "REVISIONS", requires = "history")]
    range: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Record every current finding in .secret-scanner-baseline so later scans
    /// report only new ones
    #[arg(long)]
    write_baseline: bool,

    /// Install a pre-commit hook that runs `git-secret-scanner --staged`
    #[arg(long, conflicts_with_all = ["staged", "history", "write_baseline", "paths"])]
    install_hook: bool,

    /// Limit the scan to these files or directories
    paths: Vec<OsString>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    /// One finding per line
    Text,
    /// A JSON array of findings
    Json,
    /// SARIF 2.1.0, for GitHub code scanning and other CI tools
    Sarif,
}

struct Finding {
    /// Abbreviated commit hash; empty outside --history.
    commit: String,
    path: String,
    /// `None` for a finding about the file itself.
    line: Option<usize>,
    rule: &'static str,
    /// Redacted secret; `None` for a finding about the file itself.
    redacted: Option<String>,
    fingerprint: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.commit.is_empty() {
            write!(f, "{}:", self.commit)?;
        }
        write!(f, "{}", self.path)?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        write!(f, ": {}", self.rule)?;
        if let Some(redacted) = &self.redacted {
            write!(f, ": {redacted}")?;
        }
        Ok(())
    }
}

/// Stable identity of a finding: same rule, file and secret give the same value
/// whatever the line or commit. FNV-1a, because std's hasher is not guaranteed
/// stable across Rust releases and the baseline file is committed.
fn fingerprint(rule: &str, path: &str, secret: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [rule, path, secret] {
        for &byte in part.as_bytes().iter().chain(&[0]) {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// Non-blank, non-comment lines of an optional config file.
fn config_lines(path: &str) -> Result<Vec<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context(format!("reading {path}")),
    }
}

struct Scanner {
    rules: Vec<Rule>,
    ignore: Vec<Regex>,
    /// Fingerprints of accepted findings.
    baseline: HashSet<String>,
    /// Print each finding as it is found (text format).
    stream: bool,
    findings: Vec<Finding>,
}

impl Scanner {
    fn new(stream: bool, use_baseline: bool) -> Result<Self> {
        let ignore = config_lines(IGNORE_FILE)?
            .iter()
            .map(|l| Regex::new(l).with_context(|| format!("bad regex in {IGNORE_FILE}: {l}")))
            .collect::<Result<Vec<_>>>()?;
        let baseline = if use_baseline {
            config_lines(BASELINE_FILE)?
                .iter()
                .filter_map(|l| l.split_whitespace().next().map(String::from))
                .collect()
        } else {
            HashSet::new()
        };
        Ok(Self {
            rules: rules(),
            ignore,
            baseline,
            stream,
            findings: Vec::new(),
        })
    }

    fn report(
        &mut self,
        commit: &str,
        path: &str,
        line: Option<usize>,
        rule: &'static str,
        secret: Option<&str>,
    ) {
        let fingerprint = fingerprint(rule, path, secret.unwrap_or(""));
        if self.baseline.contains(&fingerprint) {
            return;
        }
        let finding = Finding {
            commit: commit.to_string(),
            path: path.to_string(),
            line,
            rule,
            redacted: secret.map(redact),
            fingerprint,
        };
        if self.stream {
            println!("{finding}");
        }
        self.findings.push(finding);
    }

    fn skipped(&self, path: &str) -> bool {
        is_fixture(path) || self.ignore.iter().any(|re| re.is_match(path))
    }

    fn check_name(&mut self, commit: &str, path: &str) {
        if sensitive_file(path) {
            self.report(commit, path, None, "sensitive-file", None);
        }
    }

    fn check_line(&mut self, commit: &str, path: &str, strict: bool, number: usize, line: &str) {
        for (rule, secret) in scan_line(&self.rules, line, strict) {
            self.report(commit, path, Some(number), rule, Some(secret));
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
                // A submodule or a symlink to a directory: nothing to read.
                Err(_) if fs::metadata(path).is_ok_and(|m| m.is_dir()) => continue,
                Err(e) => {
                    eprintln!("warning: cannot read {path}: {e}");
                    continue;
                }
            };
            // Same binary heuristic as git: a NUL in the first 8000 bytes.
            if bytes[..bytes.len().min(8000)].contains(&0) {
                continue;
            }
            let strict = sensitive_file(path);
            for (i, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
                self.check_line("", path, strict, i + 1, line);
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
        // Path of the file being read and whether it is a credentials file.
        let mut file: Option<(String, bool)> = None;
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
                commit = hash.to_string();
                in_header = true;
            } else if line.starts_with("diff --git ") {
                file = None;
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
                        file = Some((p.to_string(), sensitive_file(p)));
                    }
                }
            } else if let Some((path, strict)) = &file {
                if let Some(added) = line.strip_prefix('+') {
                    self.check_line(&commit, path, *strict, number, added);
                    number += 1;
                } else if line.starts_with(' ') {
                    number += 1;
                }
            }
        }
    }

    fn json(&self) -> Value {
        self.findings
            .iter()
            .map(|f| {
                json!({
                    "commit": (!f.commit.is_empty()).then_some(&f.commit),
                    "path": f.path,
                    "line": f.line,
                    "rule": f.rule,
                    "match": f.redacted,
                    "fingerprint": f.fingerprint,
                })
            })
            .collect()
    }

    fn sarif(&self) -> Value {
        let results: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                let mut location = json!({ "artifactLocation": { "uri": f.path } });
                if let Some(line) = f.line {
                    location["region"] = json!({ "startLine": line });
                }
                json!({
                    "ruleId": f.rule,
                    "level": "error",
                    "message": { "text": f.to_string() },
                    "locations": [{ "physicalLocation": location }],
                    "partialFingerprints": { "secretScanner/v1": f.fingerprint },
                })
            })
            .collect();
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": {
                    "name": env!("CARGO_PKG_NAME"),
                    "version": env!("CARGO_PKG_VERSION"),
                } },
                "results": results,
            }],
        })
    }

    /// Rewrite the baseline to hold exactly the findings of this scan.
    fn write_baseline(&self) -> Result<()> {
        let mut lines: Vec<String> = self
            .findings
            .iter()
            .map(|f| format!("{} {} {}\n", f.fingerprint, f.rule, f.path))
            .collect();
        lines.sort();
        lines.dedup();
        let header = "# Accepted findings: fingerprint, then rule and path for the reader.\n\
                      # Regenerate with `git-secret-scanner --write-baseline`.\n";
        fs::write(BASELINE_FILE, format!("{header}{}", lines.concat()))
            .with_context(|| format!("writing {BASELINE_FILE}"))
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

/// Returns the number of findings that should fail the run.
fn run(cli: &Cli) -> Result<usize> {
    if cli.install_hook {
        install_hook()?;
        return Ok(0);
    }
    let mut scanner = Scanner::new(cli.format == Format::Text, !cli.write_baseline)?;
    if cli.staged {
        let args = [
            &["diff", "--cached", "--diff-filter=ACMR"],
            &PATCH_FLAGS[..],
        ]
        .concat();
        scanner.patch(&args, &cli.paths)?;
    } else if cli.history {
        let revisions = cli.range.as_deref().unwrap_or("--all");
        // The range is passed to git as an argument: do not let it be an option.
        ensure!(
            cli.range.is_none() || !revisions.starts_with('-'),
            "--range must be a revision range, not an option"
        );
        let args = [
            &["log", revisions, "-p", "--format=commit %h"],
            &PATCH_FLAGS[..],
        ]
        .concat();
        scanner.patch(&args, &cli.paths)?;
    } else {
        scanner.worktree(&cli.paths)?;
    }
    match cli.format {
        Format::Text => {}
        Format::Json => println!("{:#}", scanner.json()),
        Format::Sarif => println!("{:#}", scanner.sarif()),
    }
    if cli.write_baseline {
        scanner.write_baseline()?;
        eprintln!(
            "{} finding(s) recorded in {BASELINE_FILE}",
            scanner.findings.len()
        );
        return Ok(0);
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
            baseline: HashSet::new(),
            stream: false,
            findings: Vec::new(),
        };
        scanner.diff(patch.as_bytes()).unwrap();
        let found: Vec<String> = scanner.findings.iter().map(Finding::to_string).collect();
        assert_eq!(
            found,
            [
                "abc1234:src/a.rs:11: github-token: ghp_… (40 chars)",
                "abc1234:.env: sensitive-file",
            ]
        );
    }

    #[test]
    fn fingerprint_ignores_position_but_not_content() {
        let a = fingerprint("r", "p", "s");
        assert_eq!(a, fingerprint("r", "p", "s"));
        assert_eq!(a.len(), 16);
        assert_ne!(a, fingerprint("r", "p", "t"));
        // Parts are delimited, so moving a byte between them changes the value.
        assert_ne!(fingerprint("ab", "c", ""), fingerprint("a", "bc", ""));
    }
}
