//! Detection rules: provider regexes, filename rules, and the generic entropy check.

use regex::{Regex, RegexSet};

pub struct Rules {
    /// One pass over the line says which rules can match; only those are run.
    set: RegexSet,
    rules: Vec<(&'static str, Regex)>,
}

const GENERIC: &str = "generic-secret";

/// Ordered specific -> generic: on overlapping matches the earlier rule wins.
/// If a pattern has capture group 1, that group is the secret; otherwise the whole match is.
/// Formats were checked on 2026-11-30 against the Gitleaks default config
/// (MIT, https://github.com/gitleaks/gitleaks), from which most are adapted,
/// and provider documentation. Not verified against a source: gcp-service-account,
/// docker-config-auth, the [MNO] start of discord-bot-token, and the bodies of
/// stripe-webhook-secret, supabase-secret-key and cloudflare-api-token.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private-key",
        r#"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----"#,
    ),
    (
        "age-secret-key",
        r#"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"#,
    ),
    ("crates-io-token", r#"\bcio[A-Za-z0-9]{32}\b"#),
    (
        "pypi-token",
        r#"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}"#,
    ),
    ("rubygems-api-token", r#"\brubygems_[a-f0-9]{48}\b"#),
    ("clojars-api-token", r#"CLOJARS_[A-Za-z0-9]{60}"#),
    ("npm-token", r#"\bnpm_[A-Za-z0-9]{36}\b"#),
    ("anthropic-api-key", r#"\bsk-ant-[A-Za-z0-9_-]{20,}"#),
    ("openrouter-api-key", r#"\bsk-or-v1-[0-9a-f]{64}\b"#),
    (
        "openai-api-key",
        r#"\bsk-(?:(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"#,
    ),
    (
        "huggingface-token",
        r#"\b(?:hf_|api_org_)[A-Za-z0-9]{34}\b"#,
    ),
    ("replicate-token", r#"\br8_[A-Za-z0-9_-]{37}"#),
    ("google-api-key", r#"\bAIza[0-9A-Za-z_-]{35}"#),
    ("groq-api-key", r#"\bgsk_[A-Za-z0-9]{52,}"#),
    ("xai-api-key", r#"\bxai-[A-Za-z0-9_]{80,}"#),
    ("perplexity-api-key", r#"\bpplx-[A-Za-z0-9]{48,}"#),
    (
        "aws-access-key-id",
        r#"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"#,
    ),
    (
        "aws-bedrock-api-key",
        r#"\b(?:ABSK[A-Za-z0-9+/]{109,269}={0,2}|bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t)"#, // secret-scanner:allow (the pattern is its own match)
    ),
    ("gcp-service-account", r#""type":\s*"service_account""#),
    ("azure-storage-key", r#"AccountKey=[A-Za-z0-9+/]{86}=="#),
    (
        "azure-ad-client-secret",
        r#"(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}[0-9]Q~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])"#,
    ),
    ("alibaba-access-key-id", r#"\bLTAI[A-Za-z0-9]{20}\b"#),
    ("digitalocean-token", r#"\bdo[opr]_v1_[a-f0-9]{64}\b"#),
    (
        "github-token",
        r#"\b(?:gh[pour]_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9._-]{36,}|github_pat_[A-Za-z0-9_]{82,})"#,
    ),
    (
        "gitlab-token",
        r#"\b(?:gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_.-]{20,}|GR1348941[A-Za-z0-9_-]{20})"#,
    ),
    ("atlassian-api-token", r#"\bATATT3[A-Za-z0-9_=-]{186}"#),
    (
        "sourcegraph-access-token",
        r#"\bsgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}\b"#,
    ),
    ("docker-config-auth", r#""auth":\s*"([A-Za-z0-9+/=]{20,})""#),
    (
        "artifactory-token",
        r#"\b(?:AKCp[A-Za-z0-9]{69}|cmVmd[A-Za-z0-9]{59})\b"#,
    ),
    (
        "stripe-key",
        r#"\b(?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,99}"#,
    ),
    ("stripe-webhook-secret", r#"\bwhsec_[A-Za-z0-9+/=]{24,}"#),
    ("square-access-token", r#"\bsq0atp-[A-Za-z0-9_-]{22,60}"#),
    ("shopify-token", r#"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"#),
    (
        "slack-token",
        r#"\b(?:xox[abeoprs]-|xoxe\.xox[bp]-|xoxe\.xapp-|xapp-|xwfp-)[0-9][A-Za-z0-9-]{9,}"#,
    ),
    (
        "slack-webhook",
        r#"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}"#,
    ),
    (
        "microsoft-teams-webhook",
        r#"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9-]{36}@[a-z0-9-]{36}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9-]{36}"#,
    ),
    ("twilio-api-key", r#"\bSK[0-9a-fA-F]{32}\b"#),
    (
        "sendgrid-api-key",
        r#"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"#,
    ),
    (
        "sendinblue-api-token",
        r#"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b"#,
    ),
    ("mailchimp-api-key", r#"\b[a-f0-9]{32}-us[0-9]{2}\b"#),
    (
        "discord-bot-token",
        r#"\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"#,
    ),
    ("telegram-bot-token", r#"\b[0-9]{8,10}:A[A-Za-z0-9_-]{34}"#),
    (
        "facebook-page-access-token",
        r#"\bEAA[MC][A-Za-z0-9]{100,}"#,
    ),
    (
        "tailscale-key",
        r#"\btskey-[a-z]+-[A-Za-z0-9_]+-[A-Za-z0-9_]+"#,
    ),
    ("sentry-token", r#"\bsntry[su]_[A-Za-z0-9+/=_-]{40,}"#),
    (
        "1password-service-token",
        r#"\bops_eyJ[A-Za-z0-9+/]{250,}={0,3}"#,
    ),
    (
        "1password-secret-key",
        r#"\bA3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b"#,
    ),
    (
        "terraform-token",
        r#"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}"#,
    ),
    (
        "vault-token",
        r#"\b(?:hvs\.[A-Za-z0-9_-]{90,120}|hvb\.[A-Za-z0-9_-]{138,300})"#,
    ),
    ("doppler-api-token", r#"\bdp\.pt\.[A-Za-z0-9]{43}"#),
    ("pulumi-api-token", r#"\bpul-[a-f0-9]{40}\b"#),
    ("databricks-api-token", r#"\bdapi[a-f0-9]{32}(?:-[0-9])?\b"#),
    (
        "planetscale-token",
        r#"\bpscale_(?:tkn|oauth|pw)_[A-Za-z0-9_=.-]{32,64}"#,
    ),
    ("supabase-secret-key", r#"\bsb_secret_[A-Za-z0-9_-]{20,}"#),
    (
        "flyio-access-token",
        r#"\b(?:fo1_[A-Za-z0-9_-]{43}|fm1[ar]_[A-Za-z0-9+/]{100,}={0,3}|fm2_[A-Za-z0-9+/]{100,}={0,3})"#,
    ),
    (
        "cloudflare-api-token",
        r#"\bcf(?:k|ut|at|oat)_[A-Za-z0-9_-]{40,}"#,
    ),
    (
        "cloudflare-origin-ca-key",
        r#"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}"#,
    ),
    ("heroku-api-key", r#"\bHRKU-AA[0-9a-zA-Z_-]{58}"#),
    (
        "new-relic-key",
        r#"\b(?:NRAK-[A-Za-z0-9]{27}|NRII-[A-Za-z0-9-]{32}|NRJS-[a-f0-9]{19})"#,
    ),
    (
        "grafana-token",
        r#"\b(?:glc_[A-Za-z0-9+/]{32,400}={0,3}|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|eyJrIjoi[A-Za-z0-9]{70,400}={0,3})"#,
    ),
    (
        "dynatrace-api-token",
        r#"\bdt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}"#,
    ),
    ("sonar-api-token", r#"\bsq[upa]_[A-Za-z0-9_=-]{40}"#),
    (
        "harness-api-key",
        r#"\b(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}"#,
    ),
    ("octopus-deploy-api-key", r#"\bAPI-[A-Z0-9]{26}\b"#),
    ("openshift-user-token", r#"\bsha256~[A-Za-z0-9_-]{43}"#),
    ("infracost-api-token", r#"\bico-[a-zA-Z0-9]{32}\b"#),
    ("scalingo-api-token", r#"\btk-us-[A-Za-z0-9_-]{48}"#),
    ("prefect-api-token", r#"\bpnu_[a-zA-Z0-9]{36}\b"#),
    ("linear-api-key", r#"\blin_api_[A-Za-z0-9]{40}"#),
    ("notion-api-token", r#"\bntn_[0-9]{11}[A-Za-z0-9]{35}\b"#),
    ("airtable-pat", r#"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b"#),
    (
        "postman-api-token",
        r#"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}"#,
    ),
    ("typeform-api-token", r#"\btfp_[A-Za-z0-9_.=-]{59}"#),
    ("readme-api-token", r#"\brdme_[a-z0-9]{70}\b"#),
    ("adobe-client-secret", r#"\bp8e-[A-Za-z0-9]{32}\b"#),
    ("frameio-api-token", r#"\bfio-u-[A-Za-z0-9_=-]{64}"#),
    ("dropbox-short-lived-token", r#"\bsl\.[A-Za-z0-9_=-]{135}"#),
    (
        "duffel-api-token",
        r#"\bduffel_(?:test|live)_[A-Za-z0-9_=-]{43}"#,
    ),
    ("easypost-api-token", r#"\bEZ[AT]K[A-Za-z0-9]{54}\b"#),
    (
        "shippo-api-token",
        r#"\bshippo_(?:live|test)_[a-fA-F0-9]{40}\b"#,
    ),
    (
        "maxmind-license-key",
        r#"\b[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk\b"#,
    ),
    (
        "jwt",
        r#"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"#,
    ),
    (
        "auth-header",
        r#"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9+/=._~-]{20,})"#,
    ),
    (
        "uri-credentials",
        r#"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s:/@]{6,})@"#,
    ),
    // shortcut: only values with a digit and entropy >= 3.5 are reported, so
    // word-only passwords are missed; tune here if that trade-off is wrong for you.
    (
        GENERIC,
        r#"(?i)(?:password|passwd|secret|api[_-]?key|token)[\w.-]*["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_~!@#$%^&*-]{8,})(?:["'\s,;]|$)"#,
    ),
];

pub fn rules() -> Rules {
    // Built-in constants; `all_patterns_compile_and_match` proves they compile.
    Rules {
        set: RegexSet::new(PATTERNS.iter().map(|p| p.1)).expect("built-in patterns compile"),
        rules: PATTERNS
            .iter()
            .map(|&(id, pattern)| (id, Regex::new(pattern).expect("built-in pattern compiles")))
            .collect(),
    }
}

/// Returns `(rule id, secret)` for every secret on the line. Callers must
/// `redact` the secret before showing it.
///
/// `strict` is for files that exist to hold credentials (`.env`, `.npmrc`...):
/// there the generic rule reports any non-placeholder value, random-looking or not.
pub fn scan_line<'a>(rules: &Rules, line: &'a str, strict: bool) -> Vec<(&'static str, &'a str)> {
    if line.contains("secret-scanner:allow") || line.contains("gitleaks:allow") {
        return Vec::new();
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut found = Vec::new();
    // Ascending index order keeps the specific-before-generic precedence.
    for (id, re) in rules.set.matches(line).iter().map(|i| &rules.rules[i]) {
        for caps in re.captures_iter(line) {
            let Some(m) = caps.get(1).or(caps.get(0)) else {
                continue;
            };
            let secret = m.as_str();
            if spans.iter().any(|&(s, e)| m.start() < e && s < m.end()) || is_placeholder(secret) {
                continue;
            }
            if *id == GENERIC
                && !strict
                && !(secret.bytes().any(|b| b.is_ascii_digit()) && entropy(secret) >= 3.5)
            {
                continue;
            }
            spans.push((m.start(), m.end()));
            found.push((*id, secret));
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

    fn cyc(alphabet: &str, n: usize) -> String {
        alphabet.chars().cycle().take(n).collect()
    }

    fn hex(n: usize) -> String {
        cyc("0a1b2c3d4e5f6789", n)
    }

    /// Upper-case base32, the alphabet of AWS key ids.
    fn b32(n: usize) -> String {
        cyc("AB2CD3EF4GH5JK6LM7", n)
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
            (
                "age-secret-key",
                format!(
                    "AGE-SECRET-KEY-1{}",
                    cyc("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58)
                ),
            ),
            ("crates-io-token", format!("cio{}", f(32))),
            (
                "pypi-token",
                format!("password = pypi-AgEIcHlwaS5vcmc{}", f(60)),
            ),
            ("rubygems-api-token", format!("rubygems_{}", hex(48))),
            ("clojars-api-token", format!("CLOJARS_{}", f(60))),
            (
                "npm-token",
                format!("//registry.npmjs.org/:_authToken=npm_{}", f(36)),
            ),
            ("anthropic-api-key", format!("sk-ant-api03-{}", f(40))),
            ("anthropic-api-key", format!("sk-ant-admin01-{}", f(40))),
            ("openrouter-api-key", format!("sk-or-v1-{}", hex(64))),
            (
                "openai-api-key",
                format!("OPENAI_API_KEY=sk-proj-{}T3BlbkFJ{}", f(74), f(74)),
            ),
            (
                "openai-api-key",
                format!("sk-svcacct-{}T3BlbkFJ{}", f(58), f(58)),
            ),
            ("openai-api-key", format!("sk-{}T3BlbkFJ{}", f(20), f(20))),
            ("huggingface-token", format!("hf_{}", f(34))),
            ("huggingface-token", format!("api_org_{}", f(34))),
            ("replicate-token", format!("r8_{}", f(37))),
            ("google-api-key", format!("AIza{}", f(35))),
            ("groq-api-key", format!("gsk_{}", f(52))),
            ("xai-api-key", format!("xai-{}", f(80))),
            ("perplexity-api-key", format!("pplx-{}", f(48))),
            ("aws-access-key-id", format!("AKIA{}", b32(16))),
            ("aws-access-key-id", format!("ASIA{}", b32(16))),
            ("aws-bedrock-api-key", format!("ABSK{}", f(120))),
            (
                "gcp-service-account",
                format!(r#""type": "service_{}","#, "account"),
            ),
            ("azure-storage-key", format!("AccountKey={}==", f(86))),
            (
                "azure-ad-client-secret",
                format!("value: abc8{}~{}", "Q", f(34)),
            ),
            ("alibaba-access-key-id", format!("LTAI{}", f(20))),
            ("digitalocean-token", format!("dop_v1_{}", hex(64))),
            ("github-token", format!("ghp_{}", f(36))),
            (
                "github-token",
                format!("ghs_123456_{}.{}.{}", f(20), f(20), f(20)),
            ),
            ("github-token", format!("github_pat_{}", f(82))),
            ("gitlab-token", format!("glpat-{}", f(20))),
            ("gitlab-token", format!("glrt-{}.{}", f(20), f(9))),
            ("atlassian-api-token", format!("ATATT3{}", f(186))),
            ("sourcegraph-access-token", format!("sgp_{}", hex(40))),
            ("docker-config-auth", format!(r#""auth": "{}""#, f(40))),
            ("artifactory-token", format!("AKCp{}", f(69))),
            ("stripe-key", format!("sk_{}_{}", "live", f(24))),
            ("stripe-key", format!("rk_{}_{}", "test", f(24))),
            ("stripe-webhook-secret", format!("whsec_{}", f(32))),
            ("square-access-token", format!("sq0atp-{}", f(22))),
            ("shopify-token", format!("shpat_{}", hex(32))),
            ("slack-token", format!("xox{}-1234567890-{}", "b", f(24))),
            ("slack-token", format!("xapp-1-{}", f(24))),
            (
                "slack-webhook",
                format!(
                    "https://hooks.slack.com/services/T{}/B{}/{}",
                    hex(8),
                    hex(8),
                    f(24)
                ),
            ),
            (
                "microsoft-teams-webhook",
                format!(
                    "https://contoso.webhook.office.com/webhookb2/{}@{}/IncomingWebhook/{}/{}",
                    hex(36),
                    hex(36),
                    hex(32),
                    hex(36)
                ),
            ),
            ("twilio-api-key", format!("SK{}", hex(32))),
            ("sendgrid-api-key", format!("SG.{}.{}", f(22), f(43))),
            (
                "sendinblue-api-token",
                format!("xkeysib-{}-{}", hex(64), f(16)),
            ),
            ("mailchimp-api-key", format!("{}-us12", hex(32))),
            (
                "discord-bot-token",
                format!("M{}.{}.{}", f(23), f(6), f(27)),
            ),
            ("telegram-bot-token", format!("123456789:AA{}", f(33))),
            ("facebook-page-access-token", format!("EAAM{}", f(100))),
            ("tailscale-key", format!("tskey-auth-{}-{}", f(12), f(32))),
            ("sentry-token", format!("sntrys_{}", f(60))),
            ("sentry-token", format!("sntryu_{}", f(64))),
            ("1password-service-token", format!("ops_eyJ{}", f(260))),
            (
                "1password-secret-key",
                format!("A3-{}-{}-{}-{}-{}", b32(6), b32(11), b32(5), b32(5), b32(5)),
            ),
            ("terraform-token", format!("{}.atlasv1.{}", f(14), f(64))),
            ("vault-token", format!("hvs.{}", f(95))),
            ("doppler-api-token", format!("dp.pt.{}", f(43))),
            ("pulumi-api-token", format!("pul-{}", hex(40))),
            ("databricks-api-token", format!("dapi{}", hex(32))),
            ("planetscale-token", format!("pscale_tkn_{}", f(40))),
            ("supabase-secret-key", format!("sb_{}_{}", "secret", f(30))),
            ("flyio-access-token", format!("fo1_{}", f(43))),
            ("cloudflare-api-token", format!("cfut_{}", f(45))),
            (
                "cloudflare-origin-ca-key",
                format!("v1.0-{}-{}", hex(24), hex(146)),
            ),
            ("heroku-api-key", format!("HRKU-AA{}", f(58))),
            ("new-relic-key", format!("NRAK-{}", f(27))),
            ("grafana-token", format!("glsa_{}_{}", f(32), hex(8))),
            ("dynatrace-api-token", format!("dt0c01.{}.{}", f(24), f(64))),
            ("sonar-api-token", format!("squ_{}", f(40))),
            (
                "harness-api-key",
                format!("pat.{}.{}.{}", f(22), f(24), f(20)),
            ),
            ("octopus-deploy-api-key", format!("API-{}", b32(26))),
            ("openshift-user-token", format!("sha256~{}", f(43))),
            ("infracost-api-token", format!("ico-{}", f(32))),
            ("scalingo-api-token", format!("tk-us-{}", f(48))),
            ("prefect-api-token", format!("pnu_{}", f(36))),
            ("linear-api-key", format!("lin_api_{}", f(40))),
            (
                "notion-api-token",
                format!("ntn_{}{}", cyc("1234567890", 11), f(35)),
            ),
            ("airtable-pat", format!("pat{}.{}", f(14), hex(64))),
            ("postman-api-token", format!("PMAK-{}-{}", hex(24), hex(34))),
            ("typeform-api-token", format!("tfp_{}", f(59))),
            ("readme-api-token", format!("rdme_{}", hex(70))),
            ("adobe-client-secret", format!("p8e-{}", f(32))),
            ("frameio-api-token", format!("fio-u-{}", f(64))),
            ("dropbox-short-lived-token", format!("sl.{}", f(135))),
            ("duffel-api-token", format!("duffel_live_{}", f(43))),
            ("easypost-api-token", format!("EZAK{}", f(54))),
            ("shippo-api-token", format!("shippo_live_{}", hex(40))),
            ("maxmind-license-key", format!("{}_{}_mmk", f(6), f(29))),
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
        for (rule, _) in &rules.rules {
            assert!(cases.iter().any(|(id, _)| id == rule), "{rule}");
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
            "xapp-frame-rust-bindings".to_string(),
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
