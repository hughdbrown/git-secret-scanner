//! Detection rules: provider regexes, filename rules, and the generic entropy check.

use regex::Regex;

pub struct Rule {
    pub id: &'static str,
    re: Regex,
}

const GENERIC: &str = "generic-secret";

/// Ordered specific -> generic: on overlapping matches the earlier rule wins.
/// If a pattern has capture group 1, that group is the secret; otherwise the whole match is.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private-key",
        r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----",
    ),
    ("crates-io-token", r"\bcio[A-Za-z0-9]{32}\b"),
    ("pypi-token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    ("anthropic-api-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openrouter-api-key", r"\bsk-or-v1-[0-9a-f]{64}"),
    (
        "openai-api-key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
    ),
    ("huggingface-token", r"\bhf_[A-Za-z0-9]{34,}"),
    ("replicate-token", r"\br8_[A-Za-z0-9]{37}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("groq-api-key", r"\bgsk_[A-Za-z0-9]{40,}"),
    ("xai-api-key", r"\bxai-[A-Za-z0-9]{60,}"),
    ("perplexity-api-key", r"\bpplx-[A-Za-z0-9]{40,}"),
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("gcp-service-account", r#""type":\s*"service_account""#),
    ("azure-storage-key", r"AccountKey=[A-Za-z0-9+/=]{80,}"),
    (
        "github-token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{80,})",
    ),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}"),
    ("docker-config-auth", r#""auth":\s*"([A-Za-z0-9+/=]{20,})""#),
    ("stripe-key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    (
        "slack-webhook",
        r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+",
    ),
    ("twilio-api-key", r"\bSK[0-9a-f]{32}\b"),
    (
        "sendgrid-api-key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
    ),
    (
        "discord-bot-token",
        r"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}",
    ),
    ("telegram-bot-token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}"),
    ("tailscale-key", r"\btskey-[a-z]+-[A-Za-z0-9]+-[A-Za-z0-9]+"),
    ("sentry-token", r"\bsntr[yu]s_[A-Za-z0-9+/=_-]{40,}"),
    (
        "1password-service-token",
        r"\bops_eyJ[A-Za-z0-9+/=_-]{100,}",
    ),
    (
        "terraform-token",
        r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}",
    ),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
    (
        "auth-header",
        r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9+/=._~-]{20,})",
    ),
    (
        "uri-credentials",
        r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s:/@]{6,})@",
    ),
    // shortcut: only values with a digit and entropy >= 3.5 are reported, so
    // word-only passwords are missed; tune here if that trade-off is wrong for you.
    (
        GENERIC,
        r#"(?i)(?:password|passwd|secret|api[_-]?key|token)[\w.-]*["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_~!@#$%^&*-]{8,})(?:["'\s,;]|$)"#,
    ),
];

pub fn rules() -> Vec<Rule> {
    PATTERNS
        .iter()
        .map(|&(id, pattern)| Rule {
            id,
            // Built-in constants; `all_patterns_compile_and_match` proves they compile.
            re: Regex::new(pattern).expect("built-in pattern compiles"),
        })
        .collect()
}

/// Returns `(rule id, secret)` for every secret on the line. Callers must
/// `redact` the secret before showing it.
///
/// `strict` is for files that exist to hold credentials (`.env`, `.npmrc`...):
/// there the generic rule reports any non-placeholder value, random-looking or not.
pub fn scan_line<'a>(rules: &[Rule], line: &'a str, strict: bool) -> Vec<(&'static str, &'a str)> {
    if line.contains("secret-scanner:allow") || line.contains("gitleaks:allow") {
        return Vec::new();
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut found = Vec::new();
    for rule in rules {
        for caps in rule.re.captures_iter(line) {
            let Some(m) = caps.get(1).or(caps.get(0)) else {
                continue;
            };
            let secret = m.as_str();
            if spans.iter().any(|&(s, e)| m.start() < e && s < m.end()) || is_placeholder(secret) {
                continue;
            }
            if rule.id == GENERIC
                && !strict
                && !(secret.bytes().any(|b| b.is_ascii_digit()) && entropy(secret) >= 3.5)
            {
                continue;
            }
            spans.push((m.start(), m.end()));
            found.push((rule.id, secret));
        }
    }
    found
}

fn is_placeholder(secret: &str) -> bool {
    // Whole-value stand-ins, mostly seen as URL passwords in tests and docs.
    const STAND_INS: &[&str] = &["password", "passwd", "secret", "hunter2"];
    const MARKERS: &[&str] = &[
        "example",
        "placeholder",
        "changeme",
        "dummy",
        "redacted",
        "your_",
        "your-",
        "xxxx",
        "****",
        "${",
        "{{",
        "<",
    ];
    let lower = secret.to_ascii_lowercase();
    STAND_INS.contains(&lower.as_str()) || MARKERS.iter().any(|m| lower.contains(m))
}

/// Shannon entropy in bits per byte.
fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn redact(secret: &str) -> String {
    let len = secret.chars().count();
    // Four characters of a short password is most of it: show none.
    let head: String = secret.chars().take(if len >= 16 { 4 } else { 0 }).collect();
    format!("{head}… ({len} chars)")
}

/// Files that should not be committed at all, whatever they contain.
pub fn sensitive_file(path: &str) -> bool {
    const NAMES: &[&str] = &[
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "credentials.toml",
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "terraform.tfstate",
        "kubeconfig",
        "secrets.yaml",
        "secrets.yml",
        "auth.json",
    ];
    const EXTENSIONS: &[&str] = &[
        "pem", "key", "p12", "pfx", "ppk", "tfvars", "keystore", "jks", "dump",
    ];
    let name = path.rsplit('/').next().unwrap_or(path);
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    // Certificates and public keys are meant to be shared.
    let public = extension == "pem" && (name.contains("cert") || name.contains("pub"));
    NAMES.contains(&name)
        || (EXTENSIONS.contains(&extension) && !public)
        || name.starts_with(".env.")
        // Shell and REPL history: .bash_history, .zsh_history, .psql_history...
        || (name.starts_with('.') && name.ends_with("_history"))
        || path.ends_with(".docker/config.json")
}

/// Template files (`.env.example` etc.) hold placeholders by convention.
pub fn is_fixture(path: &str) -> bool {
    [".example", ".sample", ".template"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Fake key material, generated so no secret-shaped literal lives in the source.
    pub(crate) fn fake(n: usize) -> String {
        "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zZcFiLoR"
            .chars()
            .cycle()
            .take(n)
            .collect()
    }

    fn hex(n: usize) -> String {
        "0a1b2c3d4e5f6789".chars().cycle().take(n).collect()
    }

    #[test]
    fn all_patterns_compile_and_match() {
        let f = fake;
        let cases: Vec<(&str, String)> = vec![
            (
                "private-key",
                format!("-----BEGIN {}PRIVATE KEY-----", "OPENSSH "),
            ),
            ("private-key", format!("-----BEGIN {}PRIVATE KEY-----", "")),
            (
                "private-key",
                format!("-----BEGIN PGP {} BLOCK-----", "PRIVATE KEY"),
            ),
            ("crates-io-token", format!("cio{}", f(32))),
            (
                "pypi-token",
                format!("password = pypi-AgEIcHlwaS5vcmc{}", f(60)),
            ),
            ("anthropic-api-key", format!("sk-ant-api03-{}", f(40))),
            ("anthropic-api-key", format!("sk-ant-admin01-{}", f(40))),
            ("openrouter-api-key", format!("sk-or-v1-{}", hex(64))),
            (
                "openai-api-key",
                format!("OPENAI_API_KEY=sk-proj-{}", f(48)),
            ),
            ("openai-api-key", format!("sk-{}", f(48))),
            ("huggingface-token", format!("hf_{}", f(34))),
            ("replicate-token", format!("r8_{}", f(37))),
            ("google-api-key", format!("AIza{}", f(35))),
            ("groq-api-key", format!("gsk_{}", f(52))),
            ("xai-api-key", format!("xai-{}", f(80))),
            ("perplexity-api-key", format!("pplx-{}", f(48))),
            ("aws-access-key-id", format!("AKIA{}", f(16).to_uppercase())),
            (
                "gcp-service-account",
                format!(r#""type": "service_{}","#, "account"),
            ),
            ("azure-storage-key", format!("AccountKey={}", f(88))),
            ("github-token", format!("ghp_{}", f(36))),
            ("github-token", format!("github_pat_{}", f(82))),
            ("gitlab-token", format!("glpat-{}", f(20))),
            (
                "npm-token",
                format!("//registry.npmjs.org/:_authToken=npm_{}", f(36)),
            ),
            ("docker-config-auth", format!(r#""auth": "{}""#, f(40))),
            ("stripe-key", format!("sk_{}_{}", "live", f(24))),
            ("slack-token", format!("xox{}-1234567890-{}", "b", f(24))),
            (
                "slack-webhook",
                format!(
                    "https://hooks.slack.com/services/T{}/B{}/{}",
                    hex(8),
                    hex(8),
                    f(24)
                ),
            ),
            ("twilio-api-key", format!("SK{}", hex(32))),
            ("sendgrid-api-key", format!("SG.{}.{}", f(22), f(43))),
            (
                "discord-bot-token",
                format!("M{}.{}.{}", f(23), f(6), f(27)),
            ),
            ("telegram-bot-token", format!("123456789:AA{}", f(33))),
            ("tailscale-key", format!("tskey-auth-{}-{}", f(12), f(32))),
            ("sentry-token", format!("sntrys_{}", f(60))),
            ("1password-service-token", format!("ops_eyJ{}", f(120))),
            ("terraform-token", format!("{}.atlasv1.{}", f(14), f(64))),
            ("jwt", format!("eyJ{}.eyJ{}.{}", f(20), f(20), f(20))),
            ("auth-header", format!("Authorization: Bearer {}", f(40))),
            (
                "uri-credentials",
                format!("{}://admin:{}@db.internal/app", "postgres", f(12)),
            ),
            (
                "uri-credentials",
                format!("{}://admin:{}@c0.mongodb.net", "mongodb+srv", f(12)),
            ),
            (GENERIC, format!("db_password = \"{}\"", f(16))),
            (GENERIC, format!("CARGO_REGISTRY_TOKEN: {}", f(24))),
        ];
        let rules = rules();
        for (id, line) in &cases {
            let ids: Vec<&str> = scan_line(&rules, line, false).iter().map(|f| f.0).collect();
            assert_eq!(ids, [*id], "line: {line}");
        }
        // Every rule is exercised by at least one case.
        for rule in &rules {
            assert!(cases.iter().any(|(id, _)| *id == rule.id), "{}", rule.id);
        }
    }

    #[test]
    fn ignores_placeholders_code_and_allowed_lines() {
        let rules = rules();
        let lines = [
            "password = \"hunter2\"".to_string(),
            "token = other_variable_name".to_string(),
            "let token = self.provider.get_token(scope1)?;".to_string(),
            "api_key = \"your_api_key_here_123\"".to_string(),
            format!("AWS_KEY=AKIA{}EXAMPLE", "IOSFODNN7"),
            "postgres://user:${DB_PASSWORD}@localhost/app".to_string(),
            "see https://example.com/docs:8080/a@b".to_string(),
            "http://user:hunter2@host/ https://u:p@h ftp://alice:pw@h".to_string(),
            format!("ghp_{} # secret-scanner:allow", fake(36)),
        ];
        for line in &lines {
            assert!(scan_line(&rules, line, false).is_empty(), "line: {line}");
        }
    }

    #[test]
    fn findings_are_redacted() {
        let secret = format!("ghp_{}", fake(36));
        assert_eq!(
            scan_line(&rules(), &secret, false),
            [("github-token", secret.as_str())]
        );
        assert_eq!(redact(&secret), "ghp_… (40 chars)");
        assert_eq!(redact("tr0ub4dor"), "… (9 chars)");
    }

    #[test]
    fn strict_files_report_word_only_passwords() {
        let rules = rules();
        let line = "DB_PASSWORD=correcthorsebattery";
        assert!(scan_line(&rules, line, false).is_empty());
        assert_eq!(
            scan_line(&rules, line, true),
            [(GENERIC, "correcthorsebattery")]
        );
        assert!(scan_line(&rules, "DB_PASSWORD=${VAULT_PASSWORD}", true).is_empty());
    }

    #[test]
    fn filename_rules() {
        for path in [
            "id_rsa",
            "home/.ssh/id_ed25519",
            "certs/server.pem",
            "a/b.key",
            ".env",
            ".env.production",
            ".aws/credentials",
            ".cargo/credentials.toml",
            "prod.tfvars",
            "release.jks",
            ".bash_history",
            "home/.docker/config.json",
        ] {
            assert!(sensitive_file(path), "{path}");
        }
        for path in [
            "src/main.rs",
            "config.json",
            "keys.md",
            "environment.rs",
            "tls/server.cert.pem",
            "index/git_function_history",
        ] {
            assert!(!sensitive_file(path), "{path}");
        }
        assert!(is_fixture(".env.example"));
        assert!(!is_fixture(".env"));
    }
}
