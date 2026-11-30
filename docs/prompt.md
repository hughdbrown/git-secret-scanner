# Purpose
Create a command line tool for scanning code files for secrets that could be pushed to git:
- ssh keys
- LLM subscription keys
- LLM token keys
- 


# Short answer
Anything that grants access, identity, or trust can leak. The categories below cover what scanners such as GitHub secret scanning and Gitleaks look for. For each one I've listed the format you can match and the files where it tends to leak. The prefixes and formats come from my own knowledge and the sources cited. Check each one against the provider's current docs before you rely on it.

# Your categories
1. SSH and other private keys

Match the PEM headers -----BEGIN OPENSSH PRIVATE KEY-----, BEGIN RSA PRIVATE KEY, BEGIN EC PRIVATE KEY, BEGIN DSA PRIVATE KEY and BEGIN PGP PRIVATE KEY BLOCK. GitHub lists generic private-key patterns such as ec_private_key.

Flag files named id_rsa, id_ed25519, *.pem, *.key, *.p12, *.pfx and *.ppk.

2. crates.io

cargo login stores the API token in ~/.cargo/credentials.toml. Flag credentials.toml and credentials files, and a [registry] token = "..." entry.

The CARGO_REGISTRY_TOKEN environment variable is also used for publishing. It often leaks through CI configs and .env files.

Registry tokens can also appear as [registries.name] token in .cargo/config.toml. Crates.io tokens usually start with cio, but verify that.

3. PyPI

Tokens start with pypi- followed by a long base64-like string, for example pypi-AgEIcHlwaS5vcmc....

Look in ~/.pypirc (password = pypi-..., username = __token__), TWINE_PASSWORD in CI files, and poetry config pypi-token output.

4. LLM API keys and tokens

OpenAI keys start with sk- or sk-proj-. Anthropic keys start with sk-ant-. This includes admin keys, which GitHub flags as anthropic_admin_api_key.

GitHub's pattern list also includes Azure OpenAI keys, Hugging Face tokens (hf_...), OpenRouter keys and Replicate tokens.

Other providers to cover are Google/Gemini keys (AIza...), Cohere, Mistral, Groq (gsk_), xAI and Perplexity (pplx-).

Subscription or session tokens are a separate risk. Examples are browser session cookies and OAuth refresh tokens saved by CLI tools, such as auth.json or ~/.config/<tool>/ files. Treat them like passwords.

5. Other secrets to detect
Cloud credentials: AWS access key IDs (AKIA...) with their secret keys, GCP service-account JSON ("type": "service_account" plus private_key), and Azure keys and Entra tokens.

6. Git hosting tokens: GitHub tokens (ghp_, gho_, ghs_, github_pat_) and GitLab tokens (glpat-).

7. Package registry tokens: npm tokens (npm_..., or _authToken= in .npmrc) and Docker config auth in ~/.docker/config.json.

8. Database URIs with credentials: postgres://user:pass@host, and MongoDB Atlas URIs with credentials.

9. Auth headers and tokens: HTTP Basic and Bearer headers, and JWTs, which match eyJ...\.eyJ...\.....

10. Payment and messaging services: Stripe (sk_live_, rk_live_), Slack (xoxb-, xoxp-, and webhook URLs), Twilio, SendGrid (SG.), Discord bot tokens and Telegram bot tokens.

11. Infrastructure tokens: Tailscale, Sentry, 1Password service accounts and Terraform tokens, which appear in GitHub's pattern list.

12. Generic assignments: password, passwd, secret, api_key or token followed by = or : and a value. Gitleaks' generic-api-key rule works this way, using entropy thresholds to cut false positives.

# Files that deserve special treatment
.env, .env.local, .env.production

terraform.tfstate and *.tfvars

kubeconfig and secrets.yaml

.netrc, .npmrc, .pypirc, .git-credentials

.aws/credentials

Shell history files, database dumps, and *.keystore or *.jks files for Android signing

# Design tips for your scanner
Combine three signals: specific regexes (a provider prefix plus a fixed length), filename rules, and entropy checks for generic cases.

Scan only staged changes in a pre-commit hook. Also support a full-history mode, because a secret that was committed and later deleted is still in git history.

Add allowlists for placeholders and test fixtures, such as .example files and EXAMPLE_KEY_DO_NOT_USE. Gitleaks supports this.

Don't write matched secrets in full to logs or reports. Redact them.

You can borrow rules rather than write them all. Gitleaks' default config and the Secrets Patterns DB, with 1,600+ regexes, are good starting points. Check their licenses first.

For tests, generate fake keys that match each format instead of using real ones.
