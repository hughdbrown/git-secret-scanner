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
