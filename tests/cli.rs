//! End-to-end tests: run the built binary against real temporary git repositories.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Fake token, generated so no secret-shaped literal lives in the source.
fn token() -> String {
    format!("ghp_{}", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zZcFiL")
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?}");
}

/// A fresh repository under cargo's per-target temp dir, named after the test.
fn repo(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q"]);
    dir
}

fn scan(dir: &Path, args: &[&str]) -> (i32, String) {
    let Output { status, stdout, .. } = Command::new(env!("CARGO_BIN_EXE_git-secret-scanner"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("scanner runs");
    (status.code().unwrap(), String::from_utf8(stdout).unwrap())
}

#[test]
fn worktree_scans_tracked_and_untracked_but_not_ignored() {
    let dir = repo("worktree");
    fs::write(dir.join("clean.txt"), "nothing here\n").unwrap();
    assert_eq!(scan(&dir, &[]), (0, String::new()));

    fs::write(dir.join("a.txt"), format!("x\nkey = \"{}\"\n", token())).unwrap();
    fs::write(dir.join("ignored.txt"), token()).unwrap();
    fs::write(dir.join(".gitignore"), "ignored.txt\n").unwrap();
    fs::write(dir.join("config.example"), token()).unwrap();
    fs::write(dir.join("blob.bin"), [token().as_bytes(), b"\0"].concat()).unwrap();
    let (code, out) = scan(&dir, &[]);
    assert_eq!(code, 1);
    assert_eq!(out, "a.txt:2: github-token: ghp_… (40 chars)\n");
    assert!(!out.contains(&token()), "output must be redacted");

    // Path arguments limit the scan.
    assert_eq!(scan(&dir, &["clean.txt"]).0, 0);
}

#[test]
fn staged_scans_only_the_index() {
    let dir = repo("staged");
    fs::write(dir.join("unstaged.txt"), token()).unwrap();
    fs::write(dir.join("ok.txt"), "fine\n").unwrap();
    git(&dir, &["add", "ok.txt"]);
    assert_eq!(scan(&dir, &["--staged"]), (0, String::new()));

    fs::write(dir.join(".env"), format!("A=1\nTOKEN={}\n", token())).unwrap();
    git(&dir, &["add", ".env"]);
    let (code, out) = scan(&dir, &["--staged"]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        ".env: sensitive-file\n.env:2: github-token: ghp_… (40 chars)\n"
    );
}

#[test]
fn history_finds_a_secret_that_was_later_deleted() {
    let dir = repo("history");
    fs::write(dir.join("a.txt"), format!("{}\n", token())).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "add"]);
    git(&dir, &["rm", "-q", "a.txt"]);
    git(&dir, &["commit", "-qm", "remove"]);

    assert_eq!(scan(&dir, &[]).0, 0, "worktree is clean");
    let (code, out) = scan(&dir, &["--history"]);
    assert_eq!(code, 1);
    assert!(
        out.ends_with(":a.txt:1: github-token: ghp_… (40 chars)\n"),
        "{out}"
    );
    assert_eq!(out.lines().count(), 1);
}

#[test]
fn ignore_file_skips_matching_paths() {
    let dir = repo("ignore");
    fs::create_dir(dir.join("fixtures")).unwrap();
    fs::write(dir.join("fixtures/key.txt"), token()).unwrap();
    assert_eq!(scan(&dir, &[]).0, 1);
    fs::write(
        dir.join(".secret-scanner-ignore"),
        "# test data\n^fixtures/\n",
    )
    .unwrap();
    assert_eq!(scan(&dir, &[]), (0, String::new()));

    fs::write(dir.join(".secret-scanner-ignore"), "(unclosed\n").unwrap();
    assert_eq!(scan(&dir, &[]).0, 2, "bad regex is an error, not a pass");
}

#[test]
fn install_hook_writes_once_and_never_overwrites() {
    let dir = repo("hook");
    let (code, out) = scan(&dir, &["--install-hook"]);
    assert_eq!(code, 0, "{out}");
    let hook = dir.join(".git/hooks/pre-commit");
    assert!(fs::read_to_string(&hook).unwrap().contains("--staged"));
    assert_eq!(scan(&dir, &["--install-hook"]).0, 2, "must not overwrite");
}

#[test]
fn outside_a_repository_is_an_error() {
    let dir = std::env::temp_dir().join("git-secret-scanner-not-a-repo");
    fs::create_dir_all(&dir).unwrap();
    // GIT_CEILING_DIRECTORIES stops git finding a repository above the temp dir.
    let out = Command::new(env!("CARGO_BIN_EXE_git-secret-scanner"))
        .current_dir(&dir)
        .env("GIT_CEILING_DIRECTORIES", std::env::temp_dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn baseline_accepts_known_findings_and_still_reports_new_ones() {
    let dir = repo("baseline");
    fs::write(dir.join("a.txt"), format!("{}\n", token())).unwrap();
    assert_eq!(scan(&dir, &[]).0, 1);
    assert_eq!(scan(&dir, &["--write-baseline"]).0, 0);
    let baseline = fs::read_to_string(dir.join(".secret-scanner-baseline")).unwrap();
    assert!(baseline.contains("github-token a.txt"), "{baseline}");
    assert!(
        !baseline.contains(&token()),
        "baseline must not hold the secret"
    );
    assert_eq!(scan(&dir, &[]), (0, String::new()));

    // Moving the accepted secret to another line keeps it accepted.
    fs::write(dir.join("a.txt"), format!("\n\n{}\n", token())).unwrap();
    assert_eq!(scan(&dir, &[]).0, 0);
    // A different secret in the same file is new.
    fs::write(dir.join("a.txt"), format!("{}\n{}X\n", token(), token())).unwrap();
    let (code, out) = scan(&dir, &[]);
    assert_eq!((code, out.lines().count()), (1, 1), "{out}");
    assert!(out.starts_with("a.txt:2:"), "{out}");
}

#[test]
fn json_and_sarif_are_valid_and_redacted() {
    let dir = repo("formats");
    fs::write(dir.join(".env"), format!("A=1\nTOKEN={}\n", token())).unwrap();

    let (code, out) = scan(&dir, &["--format", "json"]);
    assert_eq!(code, 1);
    assert!(!out.contains(&token()));
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json[0]["rule"], "sensitive-file");
    assert_eq!(json[0]["line"], serde_json::Value::Null);
    assert_eq!(json[1]["rule"], "github-token");
    assert_eq!(json[1]["path"], ".env");
    assert_eq!(json[1]["line"], 2);
    assert_eq!(json[1]["match"], "ghp_… (40 chars)");
    assert_eq!(json[1]["fingerprint"].as_str().unwrap().len(), 16);

    let (code, out) = scan(&dir, &["--format", "sarif"]);
    assert_eq!(code, 1);
    assert!(!out.contains(&token()));
    let sarif: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let location = &results[1]["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], ".env");
    assert_eq!(location["region"]["startLine"], 2);

    // A clean scan still emits a valid, empty document.
    fs::remove_file(dir.join(".env")).unwrap();
    assert_eq!(scan(&dir, &["--format", "json"]), (0, "[]\n".to_string()));
}

#[test]
fn range_limits_history_and_rejects_options() {
    let dir = repo("range");
    fs::write(dir.join("a.txt"), format!("{}\n", token())).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "one"]);
    fs::write(dir.join("b.txt"), "clean\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "two"]);

    assert_eq!(scan(&dir, &["--history"]).0, 1);
    assert_eq!(scan(&dir, &["--history", "--range", "HEAD~1..HEAD"]).0, 0);
    assert_eq!(scan(&dir, &["--history", "--range=--output=x"]).0, 2);
    assert!(!dir.join("x").exists());
}

#[test]
fn credential_files_report_word_only_passwords() {
    let dir = repo("strict");
    fs::write(dir.join("app.conf"), "password=correcthorsebattery\n").unwrap();
    assert_eq!(scan(&dir, &[]).0, 0);
    fs::write(dir.join(".env"), "PASSWORD=correcthorsebattery\n").unwrap();
    let (_, out) = scan(&dir, &[]);
    assert_eq!(
        out,
        ".env: sensitive-file\n.env:1: generic-secret: corr… (19 chars)\n"
    );
}
