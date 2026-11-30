# Where `just deploy` installs the binary; override with `just bin_dir=/some/dir deploy`.
bin_dir := env("HOME") / ".local/bin"

# List the recipes.
default:
    @just --list

# Format check, lint, tests, then scan this repository's own history.
test:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo run --quiet -- --history

# Build the optimised binary at target/release/git-secret-scanner.
build:
    cargo build --release

# Test, build, then install the binary into bin_dir.
deploy: test build
    install -d "{{bin_dir}}"
    install -m 755 target/release/git-secret-scanner "{{bin_dir}}/git-secret-scanner"
    @"{{bin_dir}}/git-secret-scanner" --version
