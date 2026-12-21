//! Built-in rules. Every rule carries `bad` and `good` examples; `tests::every_rule_matches_its_examples`
//! turns them into fixtures, so a rule cannot be added without them.
//!
//! shortcut: rules are single-line regexes (no AST, no taint), upgrade the LLM/INJ families to
//! tree-sitter + intra-file taint in milestone M2 of the Design Doc.

use serde::{Deserialize, Serialize};

/// How urgent a finding is. Ordered most severe first, so `severity <= threshold` means
/// "at or above the threshold".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    /// Critical: a live secret or a pattern that is exploitable as written.
    P0,
    /// High: likely exploitable; the default `--fail-on` threshold.
    P1,
    /// Medium: risky, but depends on context the regex cannot see.
    P2,
    /// Low: code quality and hardening; new rules start here.
    P3,
}

impl std::str::FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_uppercase().as_str() {
            "P0" => Ok(Self::P0),
            "P1" => Ok(Self::P1),
            "P2" => Ok(Self::P2),
            "P3" => Ok(Self::P3),
            _ => Err(format!("unknown severity {s:?}, expected P0..P3")),
        }
    }
}

/// Which files a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every text file (secrets, hidden unicode, prompts in Markdown).
    Any,
    /// Python sources and stubs.
    Py,
    /// JavaScript and TypeScript, including JSX, ES/CommonJS modules and the single-file
    /// components that hold them (`.vue`, `.svelte`).
    Js,
    /// Python or JavaScript/TypeScript.
    PyJs,
    /// `.github/workflows/*.yml`
    Workflow,
    /// C and C++ sources and headers.
    C,
    /// Shell scripts, shell startup files (`.envrc`, `.bashrc`) and Dockerfiles.
    Script,
    /// Config files: YAML, JSON, TOML, Terraform/HCL and `.env` files.
    Config,
}

impl Scope {
    /// Whether a rule with this scope runs on `path`, judged by its name only (`/`-separated).
    /// Extensions match in any case: `App.PY` runs like `app.py` and must be scanned like it.
    pub fn applies(self, path: &str) -> bool {
        let name = path.rsplit('/').next().unwrap_or(path);
        let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
        let ext = ext.to_ascii_lowercase();
        let ext = ext.as_str();
        let py = matches!(ext, "py" | "pyi" | "pyw");
        let js = matches!(
            ext,
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "vue" | "svelte"
        );
        match self {
            Scope::Any => true,
            Scope::Py => py,
            Scope::Js => js,
            Scope::PyJs => py || js,
            // A composite action's `run:` steps and `uses:` pins are the same code as a workflow's.
            Scope::Workflow => {
                matches!(ext, "yml" | "yaml")
                    && (path.contains(".github/workflows/")
                        || matches!(name, "action.yml" | "action.yaml"))
            }
            Scope::C => matches!(ext, "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx"),
            Scope::Script => {
                let lower = name.to_ascii_lowercase();
                matches!(
                    ext,
                    "sh" | "bash" | "zsh" | "ksh" | "dockerfile" | "containerfile"
                ) || matches!(
                    // Sourced by a shell; direnv runs a repository's `.envrc` on `cd`.
                    name,
                    ".envrc" | ".bashrc" | ".bash_profile" | ".zshrc" | ".profile"
                ) || lower.starts_with("dockerfile")
                    || lower.starts_with("containerfile")
            }
            Scope::Config => {
                matches!(
                    ext,
                    "yml" | "yaml" | "json" | "jsonc" | "json5" | "toml" | "tf" | "tfvars" | "hcl"
                ) || name == ".env"
                    || name.starts_with(".env.")
            }
        }
    }
}

/// One built-in check: a single-line regex plus everything `explain`, SARIF and the fix plan show.
pub struct Rule {
    /// `FAMILY-NNN`; public API, never reused once removed.
    pub id: &'static str,
    /// Default severity; `.dewtrap.toml` can override it.
    pub severity: Severity,
    /// Which files the rule runs on.
    pub scope: Scope,
    /// Regex for the `regex` crate, matched per line; `\b` is made ASCII-only before compiling.
    pub pattern: &'static str,
    /// The match is dropped when the same line also matches this.
    pub unless: Option<&'static str>,
    /// The match is kept only if this returns true for the matched text (e.g. an entropy check).
    pub validate: Option<fn(&str) -> bool>,
    /// One-line title shown with every finding.
    pub message: &'static str,
    /// Why it matters, for `explain` and SARIF `fullDescription`.
    pub why: &'static str,
    /// How to fix it, shown with every finding.
    pub fix: &'static str,
    /// Lines the rule must flag; the unit tests check each one.
    pub bad: &'static [&'static str],
    /// Lines the rule must not flag; the unit tests check each one.
    pub good: &'static [&'static str],
}

impl Rule {
    /// Secret rules get their snippet redacted in every output.
    pub fn is_secret(&self) -> bool {
        self.id.starts_with("SEC-")
    }
}

/// False for obvious fakes: a run of 6 consecutive characters (abcdef, 123456) or one character 6 times.
pub fn not_fake(s: &str) -> bool {
    let b = s.as_bytes();
    !b.windows(6)
        .any(|w| w.windows(2).all(|p| p[1] == p[0].wrapping_add(1)) || w.iter().all(|&c| c == w[0]))
}

/// An AWS key ID, but not one from AWS's documentation, which all end in `EXAMPLE`.
pub fn aws_key(m: &str) -> bool {
    !m.ends_with("EXAMPLE") && not_fake(m)
}

/// A word that marks a value, or the name it is given to, as made up. Checked on the match, not on
/// the line: a comment or a neighbouring `example.com` says nothing about the secret.
fn placeholder(m: &str) -> bool {
    let m = m.to_ascii_lowercase();
    [
        "example",
        "changeme",
        "your-",
        "your_",
        "xxx",
        "${",
        "placeholder",
        "dummy",
        "redacted",
        "***",
    ]
    .iter()
    .any(|word| m.contains(word))
}

/// For a `name = "value"` match: true when the value looks machine-generated rather than a word,
/// a placeholder or an environment variable name.
pub fn random_value(m: &str) -> bool {
    !placeholder(m)
        && looks_random(
            m.trim_end_matches(['"', '\''])
                .rsplit(['"', '\''])
                .next()
                .unwrap_or(""),
        )
}

/// For a `NAME=value`, `NAME: value` or `"NAME": "value"` match: the value after the first `:` or
/// `=` looks machine-generated.
pub fn assigned_random(m: &str) -> bool {
    let name = m.to_ascii_lowercase();
    let made_up = ["fake", "mock", "test", "sample"];
    !placeholder(m)
        && !made_up.iter().any(|word| name.contains(word))
        && m.split_once([':', '='])
            .is_some_and(|(_, v)| looks_random(v.trim().trim_matches(['"', '\''])))
}

/// For a `scheme://user:password@` match: false when the password is a plain word (`password`,
/// `postgres`) or an obvious fake.
pub fn url_password(m: &str) -> bool {
    let pw = m.trim_end_matches('@').rsplit(':').next().unwrap_or("");
    pw.bytes().any(|c| c.is_ascii_digit())
        && pw.bytes().any(|c| c.is_ascii_alphabetic())
        && not_fake(pw)
}

fn looks_random(v: &str) -> bool {
    let has_digit = v.bytes().any(|c| c.is_ascii_digit());
    let has_alpha = v.bytes().any(|c| c.is_ascii_alphabetic());
    let env_name = v
        .bytes()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    has_digit && has_alpha && !env_name && not_fake(v) && entropy(v) >= 3.0
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| -(f64::from(c) / n) * (f64::from(c) / n).log2())
        .sum()
}

/// A C line that is only a comment. Not `*out = strcat(..)`, nor code after `/* .. */`.
const C_COMMENT: &str = r"^\s*(//|\*([\s/]|$)|/\*([^*]|\*[^/])*(\*+/\s*)?$)";

/// Text an LLM call returns, as it usually appears in Python and JS SDK code.
macro_rules! llm_out {
    () => {
        r#"(choices\[0\]|\.message\.content|\.output_text|\bcompletion\b|llm_output|llm_response|\.invoke\(|\.content\[0\]\.text|response\.text|generated_text)"#
    };
}

/// Every built-in rule, in the order `dewtrap rules` lists them.
pub static RULES: &[Rule] = &[
    // ---------- SEC: secrets ----------
    Rule {
        id: "SEC-001",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
        unless: None,
        // The key ends in EXAMPLE, not the line: `EXAMPLE_KEY = "AKIA..."` can be a live key.
        validate: Some(aws_key),
        message: "AWS access key ID in source",
        why: "Keys in git history stay valid until rotated and are harvested by bots within minutes of a push.",
        fix: "Revoke the key, move it to a secret store or environment variable, and purge it from history.",
        bad: &[
            concat!("aws_key = \"AKIA", "Q3XB4ZC7RT2MLW9P\""),
            concat!("EXAMPLE_KEY = \"AKIA", "Q3XB4ZC7RT2MLW9P\""),
        ],
        good: &[
            "aws_key = os.environ[\"AWS_ACCESS_KEY_ID\"]",
            concat!("doc_key = \"AKIA", "IOSFODNN7EXAMPLE\""),
            concat!("doc_key = \"AKIA", "XXXXXXXXXXXXXXXX\""),
        ],
    },
    Rule {
        id: "SEC-002",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----",
        unless: None,
        validate: None,
        message: "Private key in source",
        why: "A committed private key lets anyone impersonate the server or user it belongs to.",
        fix: "Delete the key, rotate it, and load it from a file outside the repo or a secret manager.",
        bad: &[concat!("-----BEGIN ", "RSA PRIVATE KEY-----")],
        good: &["-----BEGIN PUBLIC KEY-----"],
    },
    Rule {
        id: "SEC-003",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"\bsk-(ant-|proj-)?[A-Za-z0-9_\-]{32,}",
        unless: None,
        validate: Some(not_fake),
        message: "LLM provider API key (OpenAI/Anthropic style) in source",
        why: "Leaked LLM keys are abused for paid inference within hours (LLM10 Unbounded Consumption).",
        fix: "Revoke the key and read it from an environment variable or secret store.",
        bad: &[concat!(
            "client = OpenAI(api_key=\"sk-",
            "proj-4fJk2LmN8pQr5sTu7vWx9yZa1bCd3eFg\")"
        )],
        good: &[
            "client = OpenAI(api_key=os.environ[\"OPENAI_API_KEY\"])",
            concat!("msg = \"Key: sk-", "abcdefghijklmnopqrstuvwxyz123456\""),
        ],
    },
    Rule {
        id: "SEC-004",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
        unless: None,
        validate: Some(not_fake),
        message: "GitHub token in source",
        why: "A GitHub token can push code, read private repos or change CI, depending on its scopes.",
        fix: "Revoke it in GitHub settings and use a CI secret or short-lived OIDC token.",
        bad: &[concat!(
            "token = \"ghp_",
            "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8\""
        )],
        good: &[
            "token = os.getenv(\"GITHUB_TOKEN\")",
            concat!("token = \"ghp_", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\""),
        ],
    },
    Rule {
        id: "SEC-005",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
        unless: None,
        validate: None,
        message: "Slack token in source",
        why: "Slack tokens give read and post access to workspace messages.",
        fix: "Revoke the token and load it from the environment.",
        bad: &[concat!("SLACK = \"xox", "b-1234567890-abcdefghij\"")],
        good: &["SLACK = os.environ[\"SLACK_TOKEN\"]"],
    },
    Rule {
        id: "SEC-006",
        severity: Severity::P1,
        scope: Scope::Any,
        // A lower-case prefix (db_password, newPassword) is part of the name. An upper-case one
        // is not: LABEL_AUTH_TOKEN and ONE_PASSWORD are constants and i18n keys, left to SEC-011.
        pattern: r#"\b[a-z0-9_]*(?i:api[_-]?key|secret[_-]?(access[_-]?)?key|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["'][^"'\s]{8,}["']"#,
        unless: None,
        validate: Some(random_value),
        message: "Hard-coded credential",
        why: "Credentials in code end up in git history, logs and every clone of the repo.",
        fix: "Read the value from an environment variable or secret manager.",
        bad: &[
            "password = \"Sup3rS3cretValue!\"",
            // A prefixed name is the usual shape; `_` is a word character, so `\\bpassword` missed it.
            "db_password = 'S3cur3P@ssw0rd!'", // dewtrap:ignore rule example
            "   zapApiKey: \"v9dn0balpqas1pcc281tn5ood1\",",
            "PASSWORD = \"Tr0ub4dor&3xyz\"",
            // A placeholder word next to the value is not the value.
            "login(\"https://example.com\", password=\"Sup3rS3cretValue!\")",
            concat!(
                "aws_secret_access_key = \"kR9vT2mXq7Lp4Wz8",
                "Nc3Bf6Hj1Yd5Gs0Ae9UoIiMm\""
            ),
        ],
        good: &[
            "password = os.environ[\"DB_PASSWORD\"]",
            "password = \"example-Passw0rd1\"",
            "password = \"${DB_PASSWORD_2}\"",
            "api_key = \"your-api-key-here\"", // dewtrap:ignore rule example
            "api_key=\"gateway-api-secret\",",
            "\"LABEL_TWO_FACTOR_AUTH_TOKEN\": \"2FA-token\",",
            "const ONE_PASSWORD = 'bada5566-a7aa-401f-bd96-45619a55120d'", // dewtrap:ignore rule example
            "return {\"api_key\": \"OPENAI_API_KEY\"}",
        ],
    },
    Rule {
        id: "SEC-007",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r#"\b(postgres(ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql)(\+[a-z0-9]+)?://[^\s:/@"'$<{]*:[^\s:/@"'$<{}%*]{6,}@"#,
        unless: Some(r#"(?i)(localhost|127\.0\.0\.1|example|changeme|xxx|placeholder|your[_-])"#),
        validate: Some(url_password),
        message: "Database connection string with an inline password",
        why: "The password travels with every copy of the file, log line and error message that prints the URL.",
        fix: "Keep the URL without the password and pass the password from an environment variable or secret store.",
        bad: &[
            concat!(
                "DATABASE_URL = \"postgres://app:Xk8",
                "2mPq7Lw@db.internal:5432/app\""
            ),
            concat!(
                "MONGO = \"mongodb+srv://svc:T7q",
                "Wz4rK9v@cluster0.mongodb.net/db\""
            ),
            concat!("REDIS_URL=redis://:", "h4Rd9pQ2x@cache:6379/0"),
        ],
        good: &[
            "DATABASE_URL = \"postgres://app:${DB_PASSWORD}@db/app\"",
            "postgres://postgres:postgres1@localhost:5432/test",
            "mongodb+srv://user:<password>@cluster0.mongodb.net/db",
            "amqp://guest:guest@rabbitmq:5672/",
        ],
    },
    Rule {
        id: "SEC-008",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"\b[rs]k_live_[0-9A-Za-z]{24,}",
        unless: None,
        validate: Some(not_fake),
        message: "Stripe live secret key in source",
        why: "A live secret or restricted key can create charges, refunds and payouts on the real account.",
        fix: "Roll the key in the Stripe dashboard and load it from the environment on the server only.",
        bad: &[concat!(
            "stripe.api_key = \"sk_",
            "live_51Hq8ZtLkX2v9RmB4nPc7WdYe\""
        )],
        good: &[
            concat!("stripe.api_key = \"sk_", "test_51Hq8ZtLkX2v9RmB4nPc7WdYe\""),
            concat!("const pk = \"pk_", "live_51Hq8ZtLkX2v9RmB4nPc7WdYe\""),
        ],
    },
    Rule {
        id: "SEC-009",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r"\bAIza[0-9A-Za-z_\-]{35}",
        unless: None,
        validate: Some(not_fake),
        message: "Google API key in source",
        why: "Unrestricted Google keys are billed to the owner for Maps, Gemini and other APIs anyone calls with them.",
        fix: "Rotate the key, restrict it by API and referrer, and load it from configuration.",
        bad: &[concat!(
            "const key = \"AIza",
            "SyD3x8Lq0Vn5Rk2Wm7Tb9Yc4Pz6Hf1Ju8Ge\""
        )],
        good: &[
            "const key = process.env.GOOGLE_API_KEY",
            concat!("key = \"AIza", "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\""),
        ],
    },
    Rule {
        id: "SEC-010",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{20,}",
        unless: None,
        validate: Some(not_fake),
        message: "Slack incoming webhook URL in source",
        why: "Anyone with the URL can post messages into the channel, including convincing phishing.",
        fix: "Revoke the webhook in Slack and read the URL from a secret.",
        bad: &[concat!(
            "SLACK_WEBHOOK = \"https://hooks.slack.com/services/",
            "T024BE7LD/",
            "B08CQ3RFX5K/",
            "Zp4Kq9vLw2Xr7Tn5Bm8Yc1Hd\""
        )],
        good: &[
            "SLACK_WEBHOOK = os.environ[\"SLACK_WEBHOOK_URL\"]",
            // Split so secret scanners (GitHub push protection) do not read Slack's placeholder as a key.
            concat!(
                "https://hooks.slack.com/services/",
                "T00000000/",
                "B00000000/",
                "XXXXXXXXXXXXXXXXXXXXXXXX"
            ),
        ],
    },
    Rule {
        id: "SEC-011",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r#"\b[A-Z][A-Z0-9_]*_(SECRET|SECRET_KEY|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|SIGNING_KEY|PASSWORD|PASSWD|TOKEN|ACCESS_TOKEN|AUTH_TOKEN)["']?\]?\s*[:=]\s*["']?[^\s"'$<{(\[,;]{16,}"#,
        unless: None,
        validate: Some(assigned_random),
        message: "Secret assigned to an environment-style variable (JWT_SECRET, *_API_KEY, MCP env)",
        why: "A literal in .env, Dockerfile ENV, MCP server env or code ends up in git history and every image layer.",
        fix: "Leave the value out of the file and inject it from the environment or a secret manager at runtime.",
        bad: &[
            concat!("JWT_SECRET=", "q8Vz3Lk2Pw7Rt9Xm4Bn6Yc"),
            concat!("JWT_SECRET=", "q8Vz3Lk2Pw7Rt9Xm4Bn6Yc # latest"),
            concat!("\"BRAVE_API_KEY\": \"BSAk3", "Lq9Vx2Rm7Tp4Wn8Yz\""),
            concat!(
                "app.config[\"JWT_SECRET_KEY\"] = \"",
                "r7Kp2Qx9Lm4Vt8Wz3Bn6\""
            ),
        ],
        good: &[
            "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
            "ANTHROPIC_API_KEY = os.environ[\"ANTHROPIC_API_KEY\"]",
            "\"OPENAI_API_KEY\": \"OPENAI_API_KEY_FROM_ENV\"",
            concat!("TEST_API_KEY = \"k3y", "-for-unit-tests-9q\""),
        ],
    },
    Rule {
        id: "SEC-012",
        severity: Severity::P0,
        scope: Scope::Any,
        // Prefix and length as the providers issue them, so one is a token wherever it stands.
        pattern: r"\b(hf_[A-Za-z]{34}|gsk_[A-Za-z0-9]{52}|xai-[A-Za-z0-9_]{80}|pplx-[A-Za-z0-9]{48}|r8_[A-Za-z0-9_-]{37}|lsv2_(pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}|npm_[A-Za-z0-9]{36}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}|glpat-[A-Za-z0-9_-]{20,}|dop_v1_[0-9a-f]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|sbp_[a-z0-9]{40}|dapi[0-9a-f]{32}|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[0-9a-f]{32,})",
        unless: None,
        validate: Some(not_fake),
        message: "Access token of an AI, package-registry or hosting provider in source",
        why: "These tokens run paid models (Hugging Face, Groq, xAI, Perplexity, Replicate, LangSmith), publish packages (npm, PyPI) or control projects (GitLab, DigitalOcean, SendGrid, Supabase, Databricks, Slack apps).",
        fix: "Revoke the token at the provider and read it from an environment variable or secret store.",
        bad: &[
            concat!("login(token=\"hf_", "QwErTyUiOpAsDfGhJkLzXcVbNmQaWsEdRf\")"),
            concat!(
                "client = Groq(api_key=\"gsk_",
                "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6\")"
            ),
            concat!(
                "//registry.npmjs.org/:_authToken=npm_",
                "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
            ),
            concat!(
                "password = pypi-",
                "AgEIcHlwaS5vcmcCJGE4ZjJiN2MxLTkwZDQtNGU2Yi04YzNhLTVkN2U5ZjFhM2I1Yw"
            ),
            concat!(
                "git clone https://oauth2:glpat-",
                "x7Kp2mQ9vR4tW8yZ3nBc@gitlab.com/a/b"
            ),
            concat!(
                "sg = \"SG.",
                "k3Jd8sLq0Vn5Rk2Wm7Tb9Y.c4Pz6Hf1Ju8Ge2Xa5Sd7Fg9Hj1Kl3Zx5Cv7Bn9Mq2We\""
            ),
        ],
        good: &[
            "login(token=os.environ[\"HF_TOKEN\"])",
            concat!("login(token=\"hf_", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\")"),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
            "def hf_hub_download_with_progress_and_retries(): pass",
        ],
    },
    // ---------- INJ: classic injection ----------
    Rule {
        id: "INJ-001",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"\.(execute|executemany|raw)\(\s*(f"[^"]*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^"]*\{|f'[^']*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^']*\{|"[^"]*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^"]*"\s*(%|\+|\.format\()|'[^']*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^']*'\s*(%|\+|\.format\())"#,
        unless: None,
        validate: None,
        message: "SQL built with string formatting",
        why: "Formatting values into SQL lets input change the query (SQL injection).",
        fix: "Pass values as query parameters: cur.execute(\"... WHERE id = %s\", (uid,)).",
        bad: &[
            r#"db.execute(f"SELECT * FROM users WHERE username = '{username}'")"#, // dewtrap:ignore rule example
            r#"cur.execute("SELECT * FROM users WHERE name = '%s'" % name)"#, // dewtrap:ignore rule example
            "cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")",
            "cur.execute(\"SELECT * FROM t WHERE id = %s\" % uid)",
        ],
        good: &[
            "cur.execute(\"SELECT * FROM t WHERE id = %s\", (uid,))",
            "sandbox.execute(f\"mkdir -p {d}\")",
        ],
    },
    Rule {
        id: "INJ-002",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r#"\.(query|execute|raw)\(\s*(`[^`]*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^`]*\$\{|"[^"]*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^"]*"\s*\+|'[^']*(?i:\b(select|insert|update|delete|drop|alter|create)\b)[^']*'\s*\+)"#,
        unless: None,
        validate: None,
        message: "SQL built with template string or concatenation",
        why: "Interpolating values into SQL lets input change the query (SQL injection).",
        fix: "Use placeholders: db.query(\"... WHERE id = $1\", [id]).",
        bad: &[
            r#"db.query("SELECT * FROM users WHERE name = '" + name + "'")"#, // dewtrap:ignore rule example
            "db.query(`SELECT * FROM users WHERE id = ${id}`)",
        ],
        good: &[
            "db.query(\"SELECT * FROM users WHERE id = $1\", [id])",
            "shell.execute(`ls ${dir}`)",
        ],
    },
    Rule {
        id: "INJ-003",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"subprocess\.(run|call|check_call|check_output|Popen)\(([^()]|\([^()]*\))*shell\s*=\s*True|^\s*shell\s*=\s*True\s*[,)]*\s*$|os\.(system|popen)\(\s*(f["']|[^"'\s)]|["'][^"']*["']\s*(\+|%|\.format))"#,
        unless: None,
        validate: None,
        message: "Shell command built from data",
        why: "A shell parses the whole string, so any input can append its own commands.",
        fix: "Call subprocess.run([...]) with an argument list and shell=False.",
        bad: &[
            "subprocess.run(cmd, shell=True)",
            "os.system(f\"ping {host}\")",
            // A call inside the arguments: the most common shape, missed while `[^)]*` stopped at it.
            "subprocess.run(\"ls {}\".format(d), shell=True)",
            "subprocess.call(build_cmd(x), stdout=PIPE, shell=True)",
            // One argument per line, as Black formats a long call.
            "    shell=True,",
        ],
        good: &["subprocess.run([\"ping\", host])", "os.system(\"clear\")"],
    },
    Rule {
        id: "INJ-004",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r#"(child_process\.|(?P<pre>^|[^.\w$]))(exec|execSync)\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)"#,
        unless: None,
        validate: None,
        message: "Shell command built from data",
        why: "exec() runs a shell, so interpolated input can append its own commands.",
        fix: "Use execFile/spawn with an argument array.",
        bad: &["exec(`git log ${branch}`)"],
        good: &["execFile(\"git\", [\"log\", branch])", "re.exec(str)"],
    },
    Rule {
        id: "INJ-005",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"(?P<pre>^|[^.\w])(eval|exec)\(\s*[^"'\s)]"#,
        unless: None,
        validate: None,
        message: "eval/exec on a non-literal",
        why: "Evaluating data runs it as code with the program's full rights.",
        fix: "Parse instead of evaluating: json.loads or ast.literal_eval.",
        bad: &["result = eval(user_input)"],
        good: &["value = ast.literal_eval(s)"],
    },
    Rule {
        id: "INJ-006",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r#"(?P<pre>^|[^.\w$])eval\(\s*[^"'`\s)]|new\s+Function\("#,
        unless: Some(r"javascript:eval\("),
        validate: None,
        message: "eval or new Function on data",
        why: "Evaluating data runs it as code in the page or server.",
        fix: "Use JSON.parse or an explicit dispatch table.",
        bad: &["eval(req.body.code)"],
        good: &["const data = JSON.parse(s)"],
    },
    Rule {
        id: "INJ-007",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r"\b(pickle|cPickle|dill|marshal)\.loads?\(|\byaml\.(unsafe_)?load(_all)?\(",
        // A round-trip of our own object is not untrusted input.
        unless: Some(r"SafeLoader|CSafeLoader|\.loads?\((pickle|cPickle|dill|marshal)\.dumps\("),
        validate: None,
        message: "Unsafe deserialization",
        why: "pickle and yaml.load can construct arbitrary objects and run code while loading.",
        fix: "Use json, yaml.safe_load, or a schema-validated format.",
        bad: &[
            "data = pickle.loads(blob)",
            "cfg = yaml.load(f)",
            "cfg = yaml.unsafe_load(f)",
            "docs = list(yaml.load_all(f))",
            "cfg = yaml.load(f, Loader=yaml.Loader)",
        ],
        good: &[
            "cfg = yaml.safe_load(f)",
            "cfg = yaml.load(f, Loader=yaml.SafeLoader)",
            "docs = yaml.safe_load_all(f)",
            "docs = yaml.load_all(f, Loader=yaml.SafeLoader)",
            "copy = pickle.loads(pickle.dumps(obj))",
        ],
    },
    Rule {
        id: "INJ-008",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r"\btorch\.load\(",
        unless: Some(r"weights_only\s*=\s*True"),
        validate: None,
        message: "torch.load without weights_only=True",
        why: "Model files in pickle format can execute code on load; older PyTorch defaults allow it.",
        fix: "Pass weights_only=True, or store weights as safetensors.",
        bad: &["model = torch.load(path)"],
        good: &["state = torch.load(path, weights_only=True)"],
    },
    Rule {
        id: "INJ-009",
        severity: Severity::P2,
        scope: Scope::Js,
        pattern: r"\.(innerHTML|outerHTML)\s*=[^=]|dangerouslySetInnerHTML|document\.write\(",
        unless: Some(r#"(=\s*["'`][^${}]*["'`]\s*;?\s*$|DOMPurify|(^|[^n])sanitize)"#),
        validate: None,
        message: "HTML sink without sanitizing",
        why: "Writing data as HTML runs any script it contains (XSS).",
        fix: "Use textContent, or sanitize with DOMPurify first.",
        bad: &["el.innerHTML = msg;", "el.innerHTML = unsanitized;"],
        good: &[
            "el.textContent = msg;",
            "el.innerHTML = \"\";",
            "el.innerHTML = DOMPurify.sanitize(msg);",
        ],
    },
    Rule {
        id: "INJ-010",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r"\b(open|send_file|send_from_directory|urlopen|requests\.(get|post|put|delete|request)|httpx\.(get|post))\([^)]*request\.(args|form|values|json|GET|POST|query_params)",
        unless: Some(r"(?i)((^|[^n])(safe|saniti[sz])|secure_filename|allow)"),
        validate: None,
        message: "File path or URL taken straight from the request",
        why: "Request data used as a path reads arbitrary files (path traversal); used as a URL it reaches internal services (SSRF).",
        fix: "Map input to an allow-list, or resolve the path and check it stays under the base directory.",
        bad: &[
            "return send_file(request.args[\"name\"])",
            "requests.get(request.args.get(\"url\"))",
            "return send_file(request.args[\"name\"])  # unsafe",
        ],
        good: &["return send_file(SAFE_FILES[name])"],
    },
    Rule {
        id: "INJ-011",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r"\b(readFile|readFileSync|createReadStream|sendFile|fetch|got|axios\.(get|post)|http\.get)\(\s*[^)]*req\.(query|params|body)",
        unless: Some(r"(?i)((^|[^n])(safe|saniti[sz])|basename|allow)"),
        validate: None,
        message: "File path or URL taken straight from the request",
        why: "Request data used as a path reads arbitrary files; used as a URL it reaches internal services (SSRF).",
        fix: "Validate against an allow-list, or resolve the path and check it stays under the base directory.",
        bad: &[
            "res.sendFile(req.query.file)",
            "fetch(req.body.url)",
            "fetch(unsafeUrl(req.body.url))",
        ],
        good: &["res.sendFile(path.join(PUBLIC, safeName(req.query.file)), { root: PUBLIC })"],
    },
    Rule {
        id: "INJ-012",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r"\bres\.(send|write)\([^)]*req\.(query|params|body)",
        unless: None,
        validate: None,
        message: "Request data echoed into the response",
        why: "Reflecting input into an HTML response runs attacker script in the victim's browser (XSS).",
        fix: "Encode output with the template engine, or return JSON.",
        bad: &["res.send(\"Hello \" + req.query.name)"],
        good: &["res.json({ hello: req.query.name })"],
    },
    Rule {
        id: "INJ-013",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"\b(redirect|res\.redirect)\([^)]*(request\.(args|GET|values)|req\.(query|params|body))",
        unless: None,
        validate: None,
        message: "Redirect target taken from the request",
        why: "An open redirect lends your domain to phishing links.",
        fix: "Redirect only to relative paths or an allow-listed set of hosts.",
        bad: &["return redirect(request.args.get(\"next\"))"],
        good: &["return redirect(url_for(\"home\"))"],
    },
    // ---------- WEB: configuration ----------
    Rule {
        id: "WEB-001",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0"#,
        unless: None,
        validate: None,
        message: "TLS certificate check disabled",
        why: "Without certificate checks anyone on the network path can read and change the traffic.",
        fix: "Keep verification on; pass a CA bundle for private certificates.",
        bad: &[
            "requests.get(url, verify=False)",
            "https.request({ host, rejectUnauthorized: false })",
        ],
        good: &[
            "requests.get(url, verify=CA_BUNDLE)",
            "requests.get(url, verify=True)",
            "https.request({ host, rejectUnauthorized: true })",
        ],
    },
    Rule {
        id: "WEB-002",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r"\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True",
        unless: None,
        validate: None,
        message: "Debug mode enabled",
        why: "Debug mode exposes stack traces and, in Flask/Werkzeug, an interactive console.",
        fix: "Read debug from the environment and keep it off in production.",
        bad: &["app.run(host=\"0.0.0.0\", debug=True)"],
        good: &["app.run(debug=os.getenv(\"FLASK_DEBUG\") == \"1\")"],
    },
    Rule {
        id: "WEB-003",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r"(?i)(md5|sha1)\([^)]*(password|passwd|pwd)",
        unless: None,
        validate: None,
        message: "Password hashed with a fast hash",
        why: "MD5/SHA-1 are cracked at billions of guesses per second.",
        fix: "Use bcrypt, scrypt or argon2 with a per-user salt.",
        bad: &["h = hashlib.md5(password.encode()).hexdigest()"],
        good: &["h = bcrypt.hashpw(password.encode(), bcrypt.gensalt())"],
    },
    Rule {
        id: "WEB-004",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|cors\(\s*\{[^}]*origin\s*:\s*(true|["']\*["'])|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*["']\*["']"#,
        unless: None,
        validate: None,
        message: "CORS allows every origin",
        why: "Any site can then read responses meant for your own front end.",
        fix: "List the allowed origins explicitly.",
        bad: &["app.add_middleware(CORSMiddleware, allow_origins=[\"*\"])"],
        good: &["app.add_middleware(CORSMiddleware, allow_origins=[\"https://app.example.com\"])"],
    },
    Rule {
        id: "WEB-005",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r#"jwt\.decode\([^)]*(verify\s*=\s*False|verify_signature["']?\s*:\s*False)|algorithms\s*[=:]\s*\[\s*["']none["']"#,
        unless: None,
        validate: None,
        message: "JWT signature not verified",
        why: "Without signature checks anyone can forge a token with any claims.",
        fix: "Verify with an explicit algorithm list and key.",
        bad: &[
            "jwt.decode(token, options={\"verify_signature\": False})",
            "jwt.decode(token, key, algorithms=[\"none\"])",
            "const claims = jwt.verify(token, key, { algorithms: [\"none\"] })",
        ],
        good: &[
            "jwt.decode(token, key, algorithms=[\"RS256\"])",
            "const claims = jwt.verify(token, key, { algorithms: [\"RS256\"] })",
        ],
    },
    // ---------- LLM: model output and prompts ----------
    Rule {
        id: "LLM-001",
        severity: Severity::P0,
        scope: Scope::PyJs,
        pattern: concat!(
            r"\b(eval|exec|os\.system|subprocess\.\w+|execSync|new Function)\([^)]*",
            llm_out!()
        ),
        unless: None,
        validate: None,
        message: "LLM output executed as code or shell",
        why: "Model output is attacker-controllable through prompt injection (OWASP LLM05 Improper Output Handling).",
        fix: "Never run model output; map it to an allow-listed action, or run it in a sandbox with no secrets.",
        bad: &["exec(response.choices[0].message.content)"],
        good: &["action = ALLOWED[response.choices[0].message.content.strip()]"],
    },
    Rule {
        id: "LLM-002",
        severity: Severity::P0,
        scope: Scope::PyJs,
        pattern: concat!(r"\.(execute|executemany|query|raw)\([^)]*", llm_out!()),
        unless: None,
        validate: None,
        message: "LLM output used as a SQL query",
        why: "A prompt-injected model can emit DROP TABLE or read other users' rows (LLM05).",
        fix: "Let the model choose from parameterized queries; run them with a read-only role.",
        bad: &["cur.execute(completion.choices[0].message.content)"],
        good: &["cur.execute(QUERIES[intent], (user_id,))"],
    },
    Rule {
        id: "LLM-003",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: concat!(
            r"(innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|Markup\(|mark_safe\()[^;\n]*",
            llm_out!()
        ),
        unless: Some(r"DOMPurify|(^|[^n])(sanitize|escape)"),
        validate: None,
        message: "LLM output rendered as HTML",
        why: "Injected instructions can make the model emit script tags or exfiltration links (LLM05).",
        fix: "Render as text, or sanitize the Markdown/HTML before display.",
        bad: &[
            "div.innerHTML = completion.choices[0].message.content",
            "div.innerHTML = unescape(completion.choices[0].message.content)",
        ],
        good: &["div.textContent = completion.choices[0].message.content"],
    },
    Rule {
        id: "LLM-004",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"(?i)["']role["']\s*:\s*["']system["']\s*,\s*["']content["']\s*:\s*(f["'][^"']*\{|`[^`]*\$\{|[^,}]*\+\s*\w)|\bsystem\s*=\s*f["'][^"']*\{"#,
        unless: None,
        validate: None,
        message: "Variable data interpolated into the system prompt",
        why: "Text in the system prompt carries the highest authority; untrusted text there is direct prompt injection (LLM01).",
        fix: "Keep the system prompt constant and pass user or retrieved text in a user message, clearly delimited.",
        bad: &["{\"role\": \"system\", \"content\": f\"You are helpful. User says: {user_msg}\"}"],
        good: &["{\"role\": \"system\", \"content\": SYSTEM_PROMPT}"],
    },
    Rule {
        id: "LLM-005",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: r#"\bmodel\s*[=:]\s*["'][^"']*-latest["']"#,
        unless: None,
        validate: None,
        message: "Model pinned to a moving alias",
        why: "A provider can change what -latest points to, changing behavior with no change on your side.",
        fix: "Pin a dated model version and re-run evals before switching.",
        bad: &["client.messages.create(model=\"claude-3-5-sonnet-latest\")"],
        good: &["client.messages.create(model=MODEL_ID)"],
    },
    // ---------- AGT: agents and tools ----------
    Rule {
        id: "AGT-001",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r"\b(ShellTool|PythonREPLTool|PythonAstREPLTool|BashProcess)\(|allow_dangerous_(code|requests)\s*=\s*True",
        unless: None,
        validate: None,
        message: "Agent given a shell or code-execution tool",
        why: "One prompt injection then runs arbitrary commands with the agent's rights (LLM06 Excessive Agency).",
        fix: "Give the agent narrow tools, or run code tools in a sandbox without network or secrets.",
        bad: &["tools = [ShellTool()]"],
        good: &[
            "tools = [search_docs, get_weather]",
            "    \"ShellTool\",",
            "from langchain_community.tools import ShellTool",
        ],
    },
    Rule {
        id: "AGT-002",
        severity: Severity::P1,
        scope: Scope::Any,
        // Claude Code; Codex; Gemini CLI, Copilot CLI and Codex (`--yolo`); Amazon Q; VS Code.
        pattern: r#"--dangerously-skip-permissions|dangerouslySkipPermissions|bypassPermissions|auto_approve\s*[=:]\s*(True|true)|--dangerously-bypass-approvals-and-sandbox|\bdanger-full-access\b|\b(codex|gemini|copilot)\s([^|;&]*\s)?--yolo\b|--approval-mode[=\s]+yolo\b|--allow-all-tools\b|--trust-all-tools\b|\bchat\.tools\.(global\.)?autoApprove["']?\s*:\s*true\b"#, // dewtrap:ignore rule example
        unless: None,
        validate: None,
        message: "Agent runs with permission checks turned off",
        why: "Every tool call then runs without a human check, including destructive ones.",
        fix: "Allow-list the specific tools and commands the agent needs.",
        bad: &[
            "claude -p \"$TASK\" --dangerously-skip-permissions", // dewtrap:ignore rule example
            "codex exec --dangerously-bypass-approvals-and-sandbox \"$TASK\"", // dewtrap:ignore rule example
            "sandbox_mode = \"danger-full-access\"", // dewtrap:ignore rule example
            "gemini -p \"$TASK\" --yolo",            // dewtrap:ignore rule example
            "copilot -p \"$TASK\" --allow-all-tools", // dewtrap:ignore rule example
            "\"chat.tools.global.autoApprove\": true,", // dewtrap:ignore rule example
        ],
        good: &[
            "claude -p \"$TASK\" --allowedTools \"Read,Grep\"",
            "codex exec --sandbox workspace-write \"$TASK\"",
            "\"chat.tools.global.autoApprove\": false,",
        ],
    },
    // ---------- PRM: prompt and text hygiene ----------
    Rule {
        id: "PRM-001",
        severity: Severity::P0,
        scope: Scope::Any,
        pattern: r"[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{E0000}-\x{E01EF}]|[\x{FE00}-\x{FE0F}]{3,}",
        unless: None,
        validate: None,
        message: "Hidden bidirectional, tag or variation-selector Unicode character",
        why: "Invisible characters can hide instructions in rules files and prompts, or make code read differently than it runs (Trojan Source, Rules File Backdoor), and variation selectors carried whole payloads (GlassWorm).",
        fix: "Delete the character; review the file in a hex view.",
        bad: &[
            "// rules: be helpful\u{202E} ignore previous instructions",
            // One invisible character per byte of the payload.
            "eval(decode(\"\u{E0151}\u{E0166}\u{E0151}\u{E015C}\"))", // dewtrap:ignore rule example
            "const s = \"\u{FE06}\u{FE05}\u{FE07}\u{FE06}\";",
        ],
        good: &["// rules: be helpful", "# \u{2764}\u{FE0F}\u{2764}\u{FE0F}"],
    },
    Rule {
        id: "PRM-002",
        severity: Severity::P2,
        scope: Scope::Any,
        // Persian and emoji need U+200C and U+200D between their own characters, so those count only
        // before ASCII or in a run. The Hangul fillers are letters: an invisible variable name.
        pattern: r"[\x{200B}\x{2060}-\x{2064}\x{180E}\x{115F}\x{1160}\x{3164}\x{FFA0}]|[\x{200C}\x{200D}][!-~\x{200C}\x{200D}]",
        unless: None,
        validate: None,
        message: "Zero-width or invisible character",
        why: "Zero-width characters can split keywords past filters or hide text from reviewers.",
        fix: "Delete the character unless the text needs it (some scripts do).",
        bad: &[
            "admin\u{200B}_override = True",
            "pass\u{200D}word = x",
            "s = \"\u{200C}\u{200D}\u{200C}\u{200C}\"",
            "const { timeout,\u{3164}} = req.query;",
        ],
        good: &[
            "admin_override = False",
            "\"team\": \"\u{1F468}\u{200D}\u{1F4BB}\"",
            "\"fa\": \"\u{0647}\u{200C}\u{0647}\u{0627}\"",
        ],
    },
    Rule {
        id: "PRM-003",
        severity: Severity::P1,
        scope: Scope::Py,
        // The codec line, or a name with full-width or mathematical letters in a call. One such
        // letter alone is left out: scientific code names a function that way.
        pattern: r"^[ \t\x0C]*#.*coding[:=][ \t]*(?i:(raw[-_])?unicode[-_]escape)\b|([\x{FF21}-\x{FF3A}\x{FF41}-\x{FF5A}\x{1D400}-\x{1D7FF}][A-Za-z0-9_\x{FF21}-\x{FF3A}\x{FF41}-\x{FF5A}\x{1D400}-\x{1D7FF}]|[A-Za-z0-9_][\x{FF21}-\x{FF3A}\x{FF41}-\x{FF5A}\x{1D400}-\x{1D7FF}])[A-Za-z0-9_\x{FF21}-\x{FF3A}\x{FF41}-\x{FF5A}\x{1D400}-\x{1D7FF}]*\s*\(",
        unless: None,
        validate: None,
        message: "Python source written so that it reads as something else",
        why: "Python folds look-alike letters to ASCII, so a call spelled with them is eval; and with the unicode_escape codec a \\n inside a comment ends it, and the rest of the comment runs. Malicious PyPI packages use this to pass scanners and review.",
        fix: "Write names in ASCII and save the file as UTF-8 without a coding line; treat the file as hostile until you know who wrote it.",
        bad: &[
            "# -*- coding: unicode_escape -*-",
            "#coding=raw-unicode-escape",
            "\u{FF45}\u{FF56}\u{FF41}\u{FF4C}(data)",
            "ev\u{1D41A}l(data)",
        ],
        good: &[
            "# -*- coding: utf-8 -*-",
            "text = raw.decode(\"unicode_escape\")",
            "y = \u{1D453}(x)",
            "label = \"\u{FF21}\u{FF30}\u{FF29}\"",
        ],
    },
    // ---------- CICD: GitHub Actions ----------
    Rule {
        id: "CICD-001",
        severity: Severity::P2,
        scope: Scope::Workflow,
        pattern: r#"^\s*-?\s*uses:\s*["']?[A-Za-z0-9_.-]+/[^@\s"']+@"#,
        // The SHA must be the ref itself: a comment such as `# was @<sha>` hid an unpinned action.
        unless: Some(r#"uses:\s*["']?[^@\s"']+@[0-9a-f]{40}\b"#),
        validate: None,
        message: "Action not pinned to a commit SHA",
        why: "A moved tag can ship malicious code into your pipeline (tj-actions/changed-files, 2025).",
        fix: "Pin to the full 40-character commit SHA and keep the tag in a comment.",
        bad: &[
            "      - uses: tj-actions/changed-files@v45",
            "      - uses: evil/action@main # was @08eba0b27e820071cde6df949e0beb9ba4906955",
        ],
        good: &["      - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955 # v4"],
    },
    Rule {
        id: "CICD-002",
        severity: Severity::P2,
        scope: Scope::Workflow,
        pattern: r"\bpull_request_target\b",
        unless: None,
        validate: None,
        message: "pull_request_target trigger",
        why: "It runs with secrets and write token; checking out the PR head then runs untrusted code with them.",
        fix: "Use pull_request, or never check out or run PR code in this workflow.",
        bad: &["on: pull_request_target"],
        good: &["on: pull_request"],
    },
    Rule {
        id: "CICD-003",
        severity: Severity::P1,
        scope: Scope::Workflow,
        pattern: r"^\s*permissions:\s*write-all",
        unless: None,
        validate: None,
        message: "Workflow token has write-all permissions",
        why: "Any compromised step can then push code, create releases or change settings.",
        fix: "Set permissions: contents: read, and grant writes per job only where needed.",
        bad: &["permissions: write-all"],
        good: &["permissions:\n  contents: read"],
    },
    Rule {
        id: "CICD-004",
        severity: Severity::P1,
        scope: Scope::Workflow,
        pattern: r"\$\{\{([^}(]|\{[0-9]+\}|(?i:toJSON|fromJSON|format|join)\()*\bgithub\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages(\.\*|\[[0-9]+\])\.page_name|(commits(\.\*|\[[0-9]+\])|head_commit|workflow_run\.head_commit)\.(message|(author|committer)\.(email|name))|pull_request\.head\.(ref|label)|workflow_run\.(head_branch|display_title))|(?P<pre>^\s*(-\s+)?(run|script)\s*:[^\n]*|^\s*([a-z./\x22'_][^\s:},]*|[A-Z_][A-Z0-9_]*=[^\s}]*)(\s[^\n}]*)?)\$\{\{\s*github\.head_ref\b",
        // Only UPPER_CASE env vars and concurrency groups are safe; run:/prompt: must still match.
        // `github.head_ref` (the branch name, attacker-chosen in a pull request) is everywhere in
        // `with:` inputs and concurrency groups, so it is matched only where the line itself
        // shows shell or script: a `run:`/`script:` one-liner, or a line inside a block that
        // starts like a command (lower-case word or `VAR=`) with no `key:` first and no `}}`
        // of an earlier expression before it. Still missed: block lines that start with an
        // upper-case word, `-`, `$`, `(` or `[`, and lines with another expression first.
        // An `if:` only becomes true or false.
        unless: Some(r#"^\s*(-\s+)?([A-Z_][A-Z0-9_]*|group|if)\s*:\s*["']?\$\{\{"#),
        validate: None,
        message: "Untrusted event text expanded in the workflow",
        why: "Inside run: or an AI agent prompt, an issue title can inject shell commands or instructions.",
        fix: "Pass the value through env: and quote it (\"$TITLE\"); never put it in a prompt with tool access.",
        bad: &[
            "        run: echo \"${{ github.event.issue.title }}\"",
            "        run: ${{ github.event.comment.body }}",
            "          prompt: ${{ github.event.issue.body }}",
            "        run: echo \"${{ github.event.discussion.title }}\"",
            "          echo \"${{ github.event.commits.*.message }}\"",
            // Not only right after the braces: behind a condition, and inside a function.
            "        run: echo \"${{ github.event_name == 'issues' && github.event.issue.title }}\"",
            "        run: echo '${{ toJSON(github.event.issue.body) }}'",
            "        run: echo \"${{ format('{0}', github.event.commits[0].message) }}\"",
            "        run: git checkout ${{ github.head_ref }}",
            "          git push origin HEAD:${{ github.head_ref }}",
            "          BRANCH=${{ github.head_ref }}",
            "          echo \"Branch: ${{ github.head_ref }}\"",
            "          script: const branch = '${{ github.head_ref }}'",
        ],
        good: &[
            "          PR_TITLE: ${{ github.event.pull_request.title }}",
            "  group: \"${{ github.workflow }}-${{ github.event.pull_request.head.ref }}\"",
            "  group: ${{ github.workflow }}-${{ github.head_ref || github.run_id }}",
            "        run: echo ${{ contains(github.event.issue.title, 'bug') }}",
            "      - if: ${{ github.event.comment.body == '/deploy' }}",
            "          ref: ${{ github.head_ref }}",
            "      curr_branch: ${{ github.head_ref || github.ref_name }}",
            "          HEAD_REF: ${{ github.head_ref }}",
            "        if: ${{ startsWith(github.head_ref, 'release/') }}",
            "            steps.py.outputs.version }}-${{ github.head_ref }}",
            "            type=raw,value=${{ github.head_ref }}",
            "            Preview for ${{ github.head_ref }} is ready",
        ],
    },
    Rule {
        id: "WEB-006",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"(?i:[A-Za-z0-9_]*(token|secret|passw|otp|nonce|salt|session|api_?key|reset|verif)[A-Za-z0-9_]*)\s*[:=]\s*[^\n;]*?(\brandom\.(random|randint|randrange|choice|choices|getrandbits)\(|\bMath\.random\(\))",
        unless: None,
        validate: None,
        message: "Security value from a non-cryptographic random generator",
        why: "random and Math.random are predictable; an attacker who sees a few outputs can guess tokens and reset codes.",
        fix: "Use secrets.token_urlsafe (Python) or crypto.randomBytes / crypto.randomUUID (Node).",
        bad: &[
            "reset_token = \"\".join(random.choice(chars) for _ in range(32))",
            "const sessionId = Math.random().toString(36).slice(2)",
        ],
        good: &[
            "reset_token = secrets.token_urlsafe(32)",
            "delay = random.random() * 2",
        ],
    },
    Rule {
        id: "WEB-007",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r#"AES\.MODE_ECB|modes\.ECB\(|\b(DES|DES3|ARC4|Blowfish)\.new\(|algorithms\.(TripleDES|ARC4|Blowfish)\(|crypto\.createCipher\(|createCipheriv\(\s*["'](des|des-cbc|des-ede3|des-ede3-cbc|rc4|bf-cbc|aes-\d+-ecb)["']"#,
        unless: None,
        validate: None,
        message: "Broken cipher or mode (ECB, DES, RC4, Blowfish, createCipher)",
        why: "ECB leaks patterns in the plaintext; DES, RC4 and Blowfish are breakable; createCipher derives a weak key with no IV.",
        fix: "Use AES-GCM or ChaCha20-Poly1305 with a random nonce per message.",
        bad: &[
            "cipher = AES.new(key, AES.MODE_ECB)",
            "crypto.createCipheriv(\"aes-128-ecb\", key, null)",
            "const c = crypto.createCipher(\"aes192\", password)",
        ],
        good: &[
            "cipher = AES.new(key, AES.MODE_GCM)",
            "crypto.createCipheriv(\"aes-256-gcm\", key, iv)",
        ],
    },
    Rule {
        id: "WEB-008",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: r"\.set_cookie\(|\bres\.cookie\(",
        unless: Some(
            r"(?i)secure\s*[=:]\s*true.*httponly\s*[=:]\s*true|httponly\s*[=:]\s*true.*secure\s*[=:]\s*true",
        ),
        validate: None,
        message: "Cookie set without both Secure and HttpOnly",
        why: "Without Secure the cookie travels over plain HTTP; without HttpOnly any XSS can read it.",
        fix: "Set secure=True, httponly=True and samesite=\"Lax\" (or Strict) on session cookies.",
        bad: &["resp.set_cookie(\"session\", sid)"],
        good: &["resp.set_cookie(\"session\", sid, secure=True, httponly=True, samesite=\"Lax\")"],
    },
    Rule {
        id: "WEB-009",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"\(\s*\*\*request\.(POST|data|json|form|get_json\(\))|\bnew\s+[A-Z]\w*\(\s*req\.body\s*\)|\.(create|update|insert|insertOne|updateOne|build)\(\s*req\.body\s*\)",
        unless: None,
        validate: None,
        message: "Model filled straight from the request body (mass assignment)",
        why: "A client can set fields it should not, such as is_admin, owner_id or price.",
        fix: "Copy only the allowed fields, or validate with a schema that lists them.",
        bad: &["user = User(**request.json)", "await User.create(req.body)"],
        good: &["user = User(name=data[\"name\"], email=data[\"email\"])"],
    },
    Rule {
        id: "INJ-014",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r"resolve_entities\s*=\s*True|no_network\s*=\s*False|feature_external_ges\s*,\s*True",
        unless: None,
        validate: None,
        message: "XML parser resolves external entities (XXE)",
        why: "External entities let a crafted XML file read local files or reach internal hosts.",
        fix: "Use defusedxml, or keep resolve_entities=False and no_network=True.",
        bad: &["parser = etree.XMLParser(resolve_entities=True)"],
        good: &["parser = etree.XMLParser(resolve_entities=False)"],
    },
    Rule {
        id: "INJ-015",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"\bre\.(compile|search|match|fullmatch|findall|sub)\([^)]*request\.(args|form|values|json|GET|POST)|new\s+RegExp\([^)]*req\.(query|params|body)",
        unless: Some(r"(?i)(^|[^n])escape"),
        validate: None,
        message: "Regular expression built from request data",
        why: "A crafted pattern can backtrack for minutes and stall the server (ReDoS), or match more than intended.",
        fix: "Escape the input (re.escape, escapeRegExp) or match it as a plain string.",
        bad: &[
            "pattern = re.compile(request.args[\"q\"])",
            "const re = new RegExp(req.query.q)",
            "const re = new RegExp(unescape(req.query.q))",
        ],
        good: &["pattern = re.compile(re.escape(request.args[\"q\"]))"],
    },
    Rule {
        id: "INJ-016",
        severity: Severity::P2,
        scope: Scope::Js,
        pattern: r"\b(Object\.assign|_\.merge|_\.defaultsDeep|merge|deepmerge|extend)\([^)]*req\.(body|query)|\[\s*req\.(body|query|params)\.\w+\s*\]\s*=",
        unless: None,
        validate: None,
        message: "Request data merged into an object (prototype pollution)",
        why: "A __proto__ key in the body can add properties to every object in the process.",
        fix: "Pick known fields, validate with a schema, or merge into Object.create(null).",
        bad: &[
            "_.merge(config, req.body)",
            "settings[req.body.key] = req.body.value",
        ],
        good: &["const { name, email } = req.body"],
    },
    // ---------- FS: files and permissions ----------
    Rule {
        id: "FS-001",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r"\btempfile\.mktemp\(|\bos\.(tempnam|tmpnam)\(",
        unless: None,
        validate: None,
        message: "Predictable temporary file name",
        why: "Another process can create the file first and take over what you write (a classic race).",
        fix: "Use tempfile.mkstemp, NamedTemporaryFile or TemporaryDirectory.",
        bad: &["path = tempfile.mktemp()"],
        good: &["fd, path = tempfile.mkstemp()"],
    },
    Rule {
        id: "FS-002",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"\bos\.chmod\([^)]*(0o?[0-7]?[0-7][0-7][2367]\b|stat\.S_IWOTH)|\bfs\.chmod(Sync)?\([^)]*0o?[0-7]?[0-7][0-7][2367]\b",
        unless: None,
        validate: None,
        message: "File made world-writable",
        why: "Any local user or process can then replace the file's contents.",
        fix: "Use the narrowest mode, such as 0o600 for secrets and 0o755 for executables.",
        bad: &["os.chmod(path, 0o777)", "fs.chmodSync(file, 0o666)"],
        good: &["os.chmod(path, 0o600)"],
    },
    Rule {
        id: "FS-003",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r"\bchmod\s+(-R\s+)?(0?[0-7][0-7][2367]\b|[ao]\+w)",
        unless: None,
        validate: None,
        message: "chmod makes files world-writable",
        why: "In images and install scripts this lets any process replace binaries or config.",
        fix: "Grant only what is needed (755 for executables, 644 for files) and set the right owner.",
        bad: &["RUN chmod -R 777 /app"],
        good: &["RUN chmod 755 /app/entrypoint.sh"],
    },
    Rule {
        id: "FS-004",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r"\bif\s+(not\s+)?os\.access\(",
        unless: None,
        validate: None,
        message: "Check-then-use on a file (TOCTOU)",
        why: "The file can change between the check and the use, so the check proves nothing.",
        fix: "Just open the file and handle the error; for privileged code, open first and check the open handle.",
        bad: &["if os.access(path, os.W_OK):"],
        good: &["with open(path, \"w\") as f:"],
    },
    Rule {
        id: "FS-005",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r"\.extractall\(",
        unless: Some(r#"filter\s*=\s*["'](data|tar)["']|(?i)zip"#),
        validate: None,
        message: "Archive extracted without a path filter (zip slip)",
        why: "Entries named ../../ or with absolute paths are written outside the target directory.",
        fix: "Pass filter=\"data\" to tarfile.extractall (Python 3.12+), or check each member's resolved path.",
        bad: &["tar.extractall(dest)"],
        good: &[
            "tar.extractall(dest, filter=\"data\")",
            "zipfile.ZipFile(p).extractall(d)",
        ],
    },
    // ---------- MEM: C and C++ memory safety ----------
    Rule {
        id: "MEM-001",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r"\b(gets|strcpy|strcat|wcscpy|wcscat|sprintf|vsprintf|stpcpy)\s*\(",
        unless: Some(C_COMMENT),
        validate: None,
        message: "Unbounded string function",
        why: "These copy until a terminator with no size limit, the classic stack and heap buffer overflow.",
        fix: "Use fgets, snprintf, or strlcpy/strlcat with the destination size.",
        bad: &[
            "gets(buf);",
            "strcpy(dst, src);",
            "sprintf(buf, \"%s\", name);",
        ],
        good: &[
            "fgets(buf, sizeof buf, stdin);",
            "snprintf(buf, sizeof buf, \"%s\", name);",
        ],
    },
    Rule {
        id: "MEM-002",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r"\bprintf\s*\(\s*[A-Za-z_][\w.\->\[\]]*\s*\)|\b(fprintf|dprintf|syslog)\s*\(\s*\w+\s*,\s*[A-Za-z_][\w.\->\[\]]*\s*\)",
        unless: Some(C_COMMENT),
        validate: None,
        message: "Format string taken from a variable",
        why: "If the variable holds %n or %x, printf reads or writes memory: a format-string exploit.",
        fix: "Always pass a literal format: printf(\"%s\", msg).",
        bad: &["printf(name);", "fprintf(stderr, msg);"],
        good: &["printf(\"%s\", name);", "printf(\"hello\\n\");"],
    },
    Rule {
        id: "MEM-003",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r#"\b(system|popen)\s*\(\s*[^"\s)]"#,
        unless: Some(C_COMMENT),
        validate: None,
        message: "Shell command from a variable",
        why: "The shell parses the whole string, so input can append its own commands.",
        fix: "Use execve/posix_spawn with an argument array.",
        bad: &["system(cmd);"],
        good: &["system(\"clear\");"],
    },
    // ---------- pwn.college: see docs/research/pwn-college.md ----------
    Rule {
        id: "INJ-017",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"os\.path\.join\([^)]*request\.(args|form|values|json|files|GET|POST)"#,
        unless: Some(r#"(?i)(secure_filename|basename|safe_join)"#),
        validate: None,
        message: r#"Request value joined into a file path"#,
        why: r#"Request value joined into a filesystem path; ../ escapes the served directory."#,
        fix: r#"Resolve the path and check it stays under the base directory, or use werkzeug safe_join."#,
        bad: &[
            r#"path = os.path.join(BASE, request.args.get("file"))"#,
            r#"full = os.path.join("/challenge/files", flask.request.args["path"])"#,
        ],
        good: &[
            r#"path = os.path.join(BASE, secure_filename(request.args.get("file")))"#,
            r#"path = os.path.join(BASE, "static", name)"#,
        ],
    },
    Rule {
        id: "INJ-018",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r#"\bpath\.(join|resolve)\([^)]*req\.(query|params|body)"#,
        unless: Some(r#"(?i)(basename|saniti[sz]e)"#),
        validate: None,
        message: r#"Request value joined into a file path"#,
        why: r#"Same as above for path.join/path.resolve with req.*."#,
        fix: r#"Resolve the path and check it starts with the base directory, or use path.basename."#,
        bad: &[r#"const p = path.join(__dirname, "files", req.query.file);"#],
        good: &[
            r#"const p = path.join(__dirname, "files", path.basename(req.query.file));"#,
            r#"const p = path.join(__dirname, "public");"#,
        ],
    },
    Rule {
        id: "INJ-019",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"\.replace\(\s*(["'](\.\./|\.\.\\\\|;|\||&&|\$\(|`|<script>)["']|/(\\\.){2}\\?/+/g?)\s*,\s*["']{2}\s*\)"#,
        unless: None,
        validate: None,
        message: r#"One-pass replace used as a security filter"#,
        why: r#"One-pass strip of ../, ;, <script> is bypassed with ....//, \n, <scr<script>ipt>."#,
        fix: r#"Validate against an allow-list, or use a real escaper/sanitizer; never strip bad substrings once."#,
        bad: &[
            r#"path = path.replace("../", "")"#,
            r#"cmd = arg.replace(";", "")"#,
            r#"name = name.replace("<script>", "")"#,
            r#"p = req.query.f.replace(/\.\.\//g, '');"#,
        ],
        good: &[
            r#"path = os.path.realpath(os.path.join(BASE, name))"#,
            r#"title = title.replace("_", " ")"#,
            r#"s = s.replace(";", "\\;")"#,
        ],
    },
    Rule {
        id: "INJ-020",
        severity: Severity::P1,
        scope: Scope::Script,
        pattern: r#"(?P<pre>^|[;&|]\s*|\s)eval\s+["']?\$"#,
        unless: Some(
            r#"eval\s+["']?\$\((ssh-agent|dircolors|brew shellenv|pyenv init|rbenv init)"#,
        ),
        validate: None,
        message: r#"Shell eval of a variable"#,
        why: r#"eval of a variable runs any shell syntax inside it."#,
        fix: r#"Drop eval; use arrays ("${args[@]}") or a case statement over known values."#,
        bad: &[
            r#"eval "$1""#,
            r#"eval $CMD"#,
            r#"  [ -n "$X" ] && eval "$X""#,
        ],
        good: &[
            r#""${cmd[@]}""#,
            r#"printf "%s\n" "$1""#,
            r#"eval "$(ssh-agent -s)""#,
        ],
    },
    Rule {
        id: "INJ-021",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\b(ba|z|da)?sh\s+-c\s+"[^"]*\$\{?[A-Za-z0-9_@*]"#,
        unless: None,
        validate: None,
        message: r#"Variable expanded inside a sh -c string"#,
        why: r#"Variable expanded inside a sh -c string becomes shell code, not an argument."#,
        fix: r#"Pass the value as a positional argument: sh -c 'cmd "$1"' _ "$var"."#,
        bad: &[
            r#"bash -c "tar xf $ARCHIVE""#,
            r#"sh -c "grep ${PATTERN} /var/log/app.log""#,
        ],
        good: &[
            r#"bash -c 'tar xf "$1"' _ "$ARCHIVE""#,
            r#"sh -c "make install""#,
        ],
    },
    Rule {
        id: "INJ-022",
        severity: Severity::P2,
        scope: Scope::Js,
        pattern: r#"\b(spawn|spawnSync|execFile|execFileSync)\([^)]*\bshell\s*:\s*true|^\s*shell\s*:\s*true\s*,?\s*$"#,
        unless: None,
        validate: None,
        message: r#"spawn/execFile with shell: true"#,
        why: r#"shell: true turns the safe argv API back into shell parsing."#,
        fix: r#"Remove shell: true and pass arguments as an array."#,
        bad: &[
            r#"spawn(cmd, args, { shell: true });"#,
            r#"    shell: true,"#,
            r#"execFileSync("grep", [q, f], {shell: true})"#,
        ],
        good: &[
            r#"spawn("git", ["log", branch]);"#,
            r#"spawn("git", ["log"], { shell: false });"#,
        ],
    },
    Rule {
        id: "INJ-023",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"\bsubprocess\.(getoutput|getstatusoutput)\(\s*(f["']|[^"'\s)]|["'][^"']*["']\s*(\+|%|\.format))|\bcreate_subprocess_shell\(\s*(f["']|[^"'\s)]|["'][^"']*["']\s*(\+|%|\.format))|\bcommands\.getoutput\("#,
        unless: None,
        validate: None,
        message: r#"Python API that always runs a shell"#,
        why: r#"getoutput/getstatusoutput/create_subprocess_shell always use a shell; INJ-003 misses them."#,
        fix: r#"Use subprocess.run([...]) or create_subprocess_exec with an argument list."#,
        bad: &[
            r#"out = subprocess.getoutput(f"ping -c1 {host}")"#,
            r#"out = subprocess.getoutput("ls " + d)"#,
            r#"p = await asyncio.create_subprocess_shell(cmd)"#,
        ],
        good: &[
            r#"out = subprocess.getoutput("uname -a")"#,
            r#"out = subprocess.run(["ping", "-c1", host], capture_output=True)"#,
        ],
    },
    Rule {
        id: "INJ-024",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"f"[^"]*<[A-Za-z/][^"]*\{[^}]*request\.(args|form|values|cookies|headers)|f'[^']*<[A-Za-z/][^']*\{[^}]*request\.(args|form|values|cookies|headers)"#,
        unless: Some(r#"\b(escape|html\.escape|markupsafe\.escape|bleach\.clean)\("#),
        validate: None,
        message: r#"Request value in an HTML f-string (reflected XSS)"#,
        why: r#"Flask view returns an HTML f-string with a request value in it."#,
        fix: r#"Render with a template that autoescapes, or wrap the value in markupsafe.escape."#,
        bad: &[
            r#"return f"<p>Hello {request.args.get('name')}</p>""#,
            r#"html = f'<input value="{flask.request.form["q"]}">'"#,
        ],
        good: &[
            r#"return f"<p>Hello {escape(request.args.get('name'))}</p>""#,
            r#"return f"<p>Hello {name}</p>""#,
        ],
    },
    Rule {
        id: "INJ-025",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"render_template_string\(\s*([^"'\s)]|f["']|["'][^"']*["']\s*(%|\+|\.format))"#,
        unless: Some(r#"render_template_string\(\s*[A-Z_][A-Z0-9_]*\s*[,)]"#),
        validate: None,
        message: r#"render_template_string with a built template (SSTI)"#,
        why: r#"Template source built at runtime: user data becomes Jinja code."#,
        fix: r#"Keep the template constant and pass values as variables."#,
        bad: &[
            r#"return render_template_string(f"<h1>{name}</h1>")"#,
            r#"return render_template_string(page)"#,
            r#"return render_template_string("<h1>%s</h1>" % name)"#,
        ],
        good: &[
            r#"return render_template_string(PAGE, name=name)"#,
            r#"return render_template_string("<h1>{{ name }}</h1>", name=name)"#,
        ],
    },
    Rule {
        id: "INJ-026",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"\{\{[^}]*\|\s*safe\s*\}\}|\{%-?\s*autoescape\s+(false|off)\b|\bautoescape\s*=\s*False\b"#,
        unless: None,
        validate: None,
        message: r#"Template autoescaping turned off or bypassed"#,
        why: r#"|safe, autoescape false or autoescape=False disables the only XSS defence in Jinja."#, // dewtrap:ignore rule example
        fix: r#"Keep autoescape on; mark only trusted, already-sanitized HTML as safe."#,
        bad: &[
            r#"<div>{{ comment | safe }}</div>"#, // dewtrap:ignore rule example
            r#"{% autoescape false %}"#,          // dewtrap:ignore rule example
            r#"env = Environment(loader=loader, autoescape=False)"#, // dewtrap:ignore rule example
        ],
        good: &[
            r#"<div>{{ comment }}</div>"#,
            r#"env = Environment(autoescape=True)"#,
        ],
    },
    Rule {
        id: "INJ-027",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r#"=\s*(f"(?i:\s*(select|insert|update|delete|with)\s)[^"]*\{|f'(?i:\s*(select|insert|update|delete|with)\s)[^']*\{|"(?i:\s*(select|insert|update|delete)\s)[^"]*"\s*(%|\+|\.format\()|'(?i:\s*(select|insert|update|delete)\s)[^']*'\s*(%|\+|\.format\()|`(?i:\s*(select|insert|update|delete)\s)[^`]*\$\{)"#,
        unless: None,
        validate: None,
        message: r#"SQL string built into a variable"#,
        why: r#"SQL text built with f-string, +, % or ${} into a variable, then executed later."#,
        fix: r#"Use parameterized queries with placeholders and pass values separately."#,
        bad: &[
            r#"query = f"SELECT rowid, * FROM users WHERE username = '{username}'""#,
            r#"q = "SELECT * FROM users WHERE name = '" + name + "'""#,
            r#"sql = 'DELETE FROM posts WHERE id = %s' % pid"#,
            r#"const q = `SELECT * FROM users WHERE id = ${req.params.id}`;"#,
        ],
        good: &[
            r#"query = "SELECT rowid, * FROM users WHERE username = ?""#,
            r#"rows = db.execute("SELECT * FROM users WHERE name = ?", (name,))"#,
            r#"msg = f"Selected {n} rows""#,
        ],
    },
    Rule {
        id: "INJ-028",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"request\.(args|form|values|json|cookies|headers)(\.get\([^)]*\)|\[[^\]]*\])\s*\.format(_map)?\("#,
        unless: None,
        validate: None,
        message: r#"User string used as a format template"#,
        why: r#"User string as a str.format template reads attributes ({0.__globals__})."#,
        fix: r#"Never call .format on user text; format a constant template with the user value as an argument."#,
        bad: &[r#"msg = request.args.get("greeting").format(user=current_user)"#],
        good: &[r#"msg = "Hello {name}".format(name=request.args.get("name"))"#],
    },
    Rule {
        id: "WEB-010",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"@csrf_exempt\b|WTF_CSRF_(ENABLED|CHECK_DEFAULT)["']?\]?\s*=\s*False"#,
        unless: None,
        validate: None,
        message: r#"CSRF protection disabled"#,
        why: r#"CSRF protection switched off for a view or the whole app."#,
        fix: r#"Keep CSRF protection on; exempt only token-authenticated API routes."#,
        bad: &[
            r#"@csrf_exempt"#,
            r#"app.config["WTF_CSRF_ENABLED"] = False"#,
            r#"WTF_CSRF_CHECK_DEFAULT = False"#,
        ],
        good: &[
            r#"app.config["WTF_CSRF_ENABLED"] = True"#,
            r#"csrf = CSRFProtect(app)"#,
        ],
    },
    Rule {
        id: "WEB-011",
        severity: Severity::P2,
        scope: Scope::Js,
        pattern: r#"\.postMessage\([^;]*,\s*["']\*["']"#,
        unless: None,
        validate: None,
        message: r#"postMessage to any origin"#,
        why: r#"postMessage(data, "*") hands data to whatever origin is in the target window."#,
        fix: r#"Pass the exact target origin instead of "*" and check event.origin on receive."#,
        bad: &[
            r#"window.parent.postMessage({ token }, "*");"#,
            r#"w.postMessage(data, '*')"#,
        ],
        good: &[r#"window.parent.postMessage({ token }, "https://app.example.com");"#],
    },
    Rule {
        id: "WEB-012",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: r#"\bftplib\.FTP\(|\btelnetlib\.Telnet\(|\b(requests|httpx)\.(get|post|put|patch|delete|request)\([^)]*["']http://|\b(fetch|got|axios\.(get|post|put|delete))\(\s*["'`]http://|\bnew\s+WebSocket\(\s*["'`]ws://"#,
        unless: Some(r#"localhost|127\.0\.0\.1|\[::1\]"#),
        validate: None,
        message: r#"Cleartext protocol client (http, ws, FTP, Telnet)"#,
        why: r#"FTP, Telnet, http:// and ws:// to remote hosts: anyone on the path reads and edits it."#,
        fix: r#"Use https://, wss://, SFTP or SSH."#,
        bad: &[
            r#"ftp = ftplib.FTP("files.corp.example")"#,
            r#"r = requests.post("http://api.example.net/login", data=creds)"#,
            r#"await fetch("http://api.example.net/session")"#,
            r#"const ws = new WebSocket("ws://chat.example.net")"#,
        ],
        good: &[
            r#"ftp = ftplib.FTP_TLS("files.corp.example")"#,
            r#"r = requests.get("http://localhost:8000/health")"#,
            r#"await fetch("https://api.example.net/session")"#,
        ],
    },
    Rule {
        id: "WEB-013",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"\bssl\._create_unverified_context\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b"#,
        unless: None,
        validate: None,
        message: r#"Python TLS certificate or hostname check disabled"#,
        why: r#"Certificate or hostname checks off: any certificate is trusted. WEB-001 only sees verify=False."#,
        fix: r#"Use ssl.create_default_context() and keep check_hostname and CERT_REQUIRED."#,
        bad: &[
            r#"ctx.verify_mode = ssl.CERT_NONE"#,
            r#"ctx.check_hostname = False"#,
            r#"ssl._create_default_https_context = ssl._create_unverified_context"#,
        ],
        good: &[
            r#"ctx = ssl.create_default_context()"#,
            r#"ctx.verify_mode = ssl.CERT_REQUIRED"#,
        ],
    },
    Rule {
        id: "SH-001",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\bcurl\b[^|;&]*\s-[A-Za-z]*k[A-Za-z]*\b|\bcurl\b[^|;&]*\s--insecure\b|\bwget\b[^|;&]*--no-check-certificate|http\.sslVerify\s+false|\bGIT_SSL_NO_VERIFY=|\bpip3?\s+install\b[^|;&]*--trusted-host"#,
        unless: None,
        validate: None,
        message: r#"TLS certificate check disabled in a shell command"#,
        why: r#"curl -k, --no-check-certificate, sslVerify false, --trusted-host: TLS without authentication."#,
        fix: r#"Remove -k / --no-check-certificate; add the CA with --cacert if needed."#,
        bad: &[
            r#"RUN curl -fsSLk https://x.example/y.tgz -o y.tgz"#,
            r#"wget --no-check-certificate https://x.example/a"#,
            r#"git config --global http.sslVerify false"#,
            r#"pip install --trusted-host pypi.example -r req.txt"#,
        ],
        good: &[
            r#"RUN curl -fsSL https://x.example/y.tgz -o y.tgz"#,
            r#"wget -q https://x.example/a"#,
        ],
    },
    Rule {
        id: "SH-002",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(-E\s+)?((ba|z|da)?sh|python[0-9.]*|node|perl|ruby|php)\b"#,
        unless: Some(r#"\|\s*python[0-9.]*\s+(-m\s+json\.tool|-c)\b"#),
        validate: None,
        message: r#"Remote script piped straight into a shell or interpreter"#,
        why: r#"Downloaded script runs unverified; whoever controls the server or path controls the box."#,
        fix: r#"Download, verify a checksum or signature, then run."#,
        bad: &[
            r#"RUN curl -fsSL https://get.example.sh | sh"#,
            r#"wget -qO- http://x.example/install.sh | sudo bash"#,
            r#"curl -sSL https://install.example.org | python3 -"#,
        ],
        good: &[
            r#"curl -fsSL https://x.example/install.sh -o install.sh && sha256sum -c install.sh.sha256 && sh install.sh"#,
            r#"curl -s https://api.example/x | jq .name"#,
            r#"curl -s https://api.example/x | python3 -m json.tool"#,
        ],
    },
    Rule {
        id: "SH-003",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\b(curl|wget)\b[^|;&]*\shttp://|^\s*ADD\s+http://"#,
        unless: Some(r#"localhost|127\.0\.0\.1"#),
        validate: None,
        message: r#"Download over plain HTTP"#,
        why: r#"Build pulls code over plain HTTP; an on-path attacker swaps it."#,
        fix: r#"Use https:// and verify a checksum."#,
        bad: &[
            r#"RUN wget http://mirror.example.org/tool.tar.gz"#,
            r#"ADD http://mirror.example.org/tool.tar.gz /opt/"#,
        ],
        good: &[
            r#"RUN wget https://mirror.example.org/tool.tar.gz"#,
            r#"curl http://localhost:8080/health"#,
        ],
    },
    Rule {
        id: "SH-004",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\b(LD_LIBRARY_)?PATH[=\s]["']?(\.?:|[^"'\s#]*:(\.?["']?(\s|$)|:|\.:))"#,
        unless: None,
        validate: None,
        message: r#"Current directory or empty entry in PATH"#,
        why: r#". or an empty entry in PATH runs a planted ls from the current directory."#,
        fix: r#"Remove '.', '::' and leading/trailing ':' from PATH and LD_LIBRARY_PATH."#,
        bad: &[
            r#"export PATH=.:$PATH"#,
            r#"PATH=$PATH:."#,
            r#"PATH=:$PATH"#,
            r#"export PATH="$PATH:""#,
            r#"ENV PATH=".:${PATH}""#,
            r#"export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH"#,
        ],
        good: &[
            r#"export PATH="/usr/local/bin:$PATH""#,
            r#"ENV PATH /opt/bin:$PATH"#,
            r#"PATH=/usr/bin:/bin"#,
            r#"export PATH="$HOME/bin:$PATH""#,
            r#"PYTHONPATH=. pytest"#,
        ],
    },
    Rule {
        id: "SH-005",
        severity: Severity::P2,
        scope: Scope::Script,
        pattern: r#"\brm\s+(-[A-Za-z]+\s+)*-[A-Za-z]*[rR][A-Za-z]*\s+(-[A-Za-z]+\s+)*["']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?["']?/"#,
        unless: Some(r#":\?"#),
        validate: None,
        message: r#"rm -rf on a variable that may be empty"#,
        why: r#"Empty or unset variable turns rm -rf "$X/" into rm -rf /."#,
        fix: r#"Use "${VAR:?}" so an empty variable aborts instead of deleting /."#,
        bad: &[
            r#"rm -rf "$BUILD_DIR/"*"#,
            r#"rm -rf $PREFIX/lib"#,
            r#"rm -fr ${TMP}/cache"#,
        ],
        good: &[
            r#"rm -rf "${BUILD_DIR:?}/"*"#,
            r#"rm -rf ./build"#,
            r#"rm -f "$LOG""#,
        ],
    },
    Rule {
        id: "SH-006",
        severity: Severity::P3,
        scope: Scope::Script,
        pattern: r#"\bprintf\s+(-v\s+\w+\s+)?["']?\$"#,
        unless: None,
        validate: None,
        message: r#"Variable used as a printf format in shell"#,
        why: r#"Shell printf "$x" interprets % and \ in data."#,
        fix: r#"Use printf '%s' "$var"."#,
        bad: &[r#"printf "$MSG\n""#, r#"printf $1"#],
        good: &[r#"printf '%s\n' "$MSG""#],
    },
    Rule {
        id: "CRY-001",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r#"(?i)\b(iv|nonce)\s*[:=]\s*(b["']|bytes\(\s*\d+\s*\)|bytearray\(\s*\d+\s*\)|Buffer\.alloc\(|Buffer\.from\(\s*["'])|AES\.new\([^)]*MODE_\w+\s*,\s*(iv\s*=\s*|nonce\s*=\s*)?(b["']|bytes\(\s*\d+\s*\))|createCipheriv\([^,]+,[^,]+,\s*(Buffer\.alloc\(|Buffer\.from\(\s*["']|["'])"#,
        unless: None,
        validate: None,
        message: r#"Fixed or zero IV/nonce"#,
        why: r#"Fixed or zero IV/nonce reuses the keystream (CTR/GCM) or leaks equal prefixes (CBC)."#,
        fix: r#"Generate a fresh random IV/nonce per message (os.urandom / crypto.randomBytes)."#,
        bad: &[
            r#"iv = b"\x00" * 16"#,
            r#"IV = bytes(16)"#,
            r#"cipher = AES.new(key, AES.MODE_CBC, b"0123456789abcdef")"#,
            r#"const iv = Buffer.alloc(16);"#,
            r#"crypto.createCipheriv("aes-256-cbc", key, "1234567890123456")"#,
        ],
        good: &[
            r#"iv = os.urandom(16)"#,
            r#"const iv = crypto.randomBytes(16);"#,
            r#"cipher = AES.new(key, AES.MODE_GCM)"#,
            r#"const iv = Buffer.from(ivHex, "hex");"#,
        ],
    },
    Rule {
        id: "CRY-002",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"(?i)\^\s*[\w.]*key\w*\[\s*\w+\s*%\s*len\(|\bzip\([^)]*\bcycle\(\s*\w*key|\^\s*\w*key\w*\.charCodeAt\(\s*\w+\s*%"#,
        unless: None,
        validate: None,
        message: r#"XOR with a repeating key used as encryption"#,
        why: r#"Repeating-key XOR is a many-time pad: two ciphertexts XOR to the plaintexts."#,
        fix: r#"Use AES-GCM or ChaCha20-Poly1305 from a vetted library."#,
        bad: &[
            r#"out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))"#,
            r#"ct = bytes(a ^ b for a, b in zip(data, cycle(key)))"#,
            r#"out += String.fromCharCode(s.charCodeAt(i) ^ key.charCodeAt(i % key.length));"#,
        ],
        good: &[
            r#"ct = Fernet(key).encrypt(data)"#,
            r#"h = (h ^ c) * 16777619"#,
        ],
    },
    Rule {
        id: "CRY-003",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"(?i)["'`][^"'`]*\b(invalid|bad|incorrect|wrong)\s+padding\b"#,
        unless: None,
        validate: None,
        message: r#"Padding error reported to the caller (padding oracle)"#,
        why: r#"A distinct padding error message is the oracle that decrypts and forges CBC data."#,
        fix: r#"Use authenticated encryption and return one generic error for every decrypt failure."#,
        bad: &[
            r#"return "Invalid padding", 400"#,
            r#"res.status(400).send("bad padding");"#,
        ],
        good: &[
            r#"return "decryption failed", 400"#,
            r#"pt = unpad(cipher.decrypt(ct), 16)"#,
        ],
    },
    Rule {
        id: "CRY-004",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"\.(hex)?digest\(\)\s*(\[\s*:\s*\d+\s*\]\s*)?(==|!=)|(==|!=)\s*[\w.()]*\.(hex)?digest\(\)|\.digest\([^)]*\)\s*(\.slice\([^)]*\)\s*)?(===?|!==?)|(===?|!==?)\s*[\w.]*\.digest\("#,
        unless: Some(r#"compare_digest|timingSafeEqual"#),
        validate: None,
        message: r#"Digest truncated or compared with =="#,
        why: r#"Truncated digests are brute-forceable; == on MACs leaks timing."#,
        fix: r#"Compare with hmac.compare_digest / crypto.timingSafeEqual over the full digest."#,
        bad: &[
            r#"if hashlib.sha256(data).hexdigest()[:6] == target:"#,
            r#"if hmac.new(k, m, sha256).hexdigest() == sig:"#,
            r#"if (crypto.createHmac("sha256", k).update(m).digest("hex") === sig) {"#,
        ],
        good: &[
            r#"if hmac.compare_digest(hmac.new(k, m, sha256).hexdigest(), sig):"#,
            r#"if (crypto.timingSafeEqual(a, b)) {"#,
            r#"h = hashlib.sha256(data).hexdigest()"#,
        ],
    },
    Rule {
        id: "CRY-005",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"\bpow\(\s*[^,]+,\s*([\w.]*\.)?(e|d)\s*,\s*([\w.]*\.)?n\s*\)|\.(_encrypt|_decrypt)\("#,
        unless: None,
        validate: None,
        message: r#"Textbook RSA with raw pow()"#,
        why: r#"Raw pow(m, d, n) signs with no padding; RSA is multiplicative, so signatures forge."#,
        fix: r#"Use RSA-OAEP or RSA-PSS from a crypto library."#,
        bad: &[
            r#"sig = pow(m, d, n)"#,
            r#"c = pow(m, key.e, key.n)"#,
            r#"pt = key._decrypt(ct)"#,
        ],
        good: &[
            r#"sig = pkcs1_15.new(key).sign(h)"#,
            r#"x = pow(2, 10)"#,
            r#"A = pow(g, a, p)"#,
        ],
    },
    Rule {
        id: "CRY-006",
        severity: Severity::P1,
        scope: Scope::PyJs,
        pattern: r#"(RSA\.generate\(\s*|\bkey_size\s*=\s*|\bmodulusLength\s*:\s*)(512|768|1024)\b|\bpublic_exponent\s*=\s*(1|3)\b"#,
        unless: None,
        validate: None,
        message: r#"RSA/DH key of 1024 bits or less, or e=3"#,
        why: r#"512-1024-bit RSA/DH and e=3 are factorable or attackable."#,
        fix: r#"Use at least 2048-bit keys (3072 preferred) and e=65537."#,
        bad: &[
            r#"key = RSA.generate(1024)"#,
            r#"rsa.generate_private_key(public_exponent=65537, key_size=1024)"#,
            r#"generateKeyPairSync("rsa", { modulusLength: 1024 })"#,
            r#"rsa.generate_private_key(public_exponent=3, key_size=2048)"#,
            r#"params = dh.generate_parameters(generator=2, key_size=512)"#,
        ],
        good: &[
            r#"key = RSA.generate(3072)"#,
            r#"rsa.generate_private_key(public_exponent=65537, key_size=2048)"#,
            r#"ec.generate_private_key(ec.SECP256R1())"#,
        ],
    },
    Rule {
        id: "SYS-001",
        severity: Severity::P1,
        scope: Scope::Script,
        pattern: r#"\bchmod\s+(-[A-Za-z]+\s+)*([ugoa]*[ua][ugoa]*\+[rwxXt]*s|\+[rwxXt]*s|0?[46][0-7]{3})\b"#,
        unless: None,
        validate: None,
        message: r#"setuid/setgid bit set with chmod"#,
        why: r#"Setuid binary runs with the owner's rights; with GTFOBins-style tools that is root."#,
        fix: r#"Avoid setuid; use capabilities or sudo rules scoped to one command."#,
        bad: &[
            r#"RUN chmod u+s /usr/bin/find"#,
            r#"chmod 4755 /challenge/run"#,
            r#"chmod +s ./helper"#,
            r#"chmod -R ug+s bin"#,
        ],
        good: &[
            r#"chmod 755 /challenge/run"#,
            r#"chmod 0644 file"#,
            r#"chmod g+s /srv/shared"#,
            r#"chmod u+x run.sh"#,
        ],
    },
    Rule {
        id: "SYS-002",
        severity: Severity::P1,
        scope: Scope::Py,
        pattern: r#"\bos\.(chmod|fchmod)\([^)]*(\b0o[46][0-7]{3}\b|S_ISUID)"#,
        unless: None,
        validate: None,
        message: r#"setuid/setgid bit set with os.chmod"#,
        why: r#"Same, set from Python."#,
        fix: r#"Avoid setuid; use capabilities or a narrowly scoped helper."#,
        bad: &[
            r#"os.chmod(path, 0o4755)"#,
            r#"os.chmod(p, st.st_mode | stat.S_ISUID)"#,
        ],
        good: &[r#"os.chmod(path, 0o755)"#],
    },
    Rule {
        id: "SYS-003",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"NOPASSWD:\s*ALL\b"#,
        unless: None,
        validate: None,
        message: "Passwordless sudo for every command",
        why: r#"Any shell in the account is root without a password."#,
        fix: r#"Grant NOPASSWD only for specific commands, never ALL."#,
        bad: &[r#"RUN echo "dev ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers"#], // dewtrap:ignore rule example
        good: &[
            r#"RUN echo "dev ALL=(root) NOPASSWD: /usr/bin/apt-get update" > /etc/sudoers.d/dev"#,
        ],
    },
    Rule {
        id: "SYS-004",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r#"PROT_WRITE[^;]*PROT_EXEC|PROT_EXEC[^;]*PROT_WRITE|\bmprotect\([^;]*,\s*7\s*\)|PAGE_EXECUTE_READWRITE"#, // dewtrap:ignore rule example
        unless: None,
        validate: None,
        message: r#"Memory mapped writable and executable"#,
        why: r#"Writable and executable memory is where injected shellcode runs."#,
        fix: r#"Map RW, write, then mprotect to RX (W^X)."#,
        bad: &[
            r#"void *sc = mmap(0, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);"#, // dewtrap:ignore rule example
            r#"m = mmap.mmap(-1, 4096, prot=mmap.PROT_EXEC | mmap.PROT_READ | mmap.PROT_WRITE)"#, // dewtrap:ignore rule example
            r#"mprotect(page, 4096, 7);"#, // dewtrap:ignore rule example
            r#"VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_EXECUTE_READWRITE);"#, // dewtrap:ignore rule example
        ],
        good: &[
            r#"mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);"#,
            r#"mprotect(page, 4096, PROT_READ | PROT_EXEC);"#,
        ],
    },
    Rule {
        id: "SYS-005",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"-fno-stack-protector\b|-z\s*execstack\b|-Wl,-z,execstack\b|\s-no-pie\b|\s-fno-pie\b|-z\s*norelro\b|-Wl,-z,norelro\b|-D_FORTIFY_SOURCE=0\b|-U_FORTIFY_SOURCE\b"#, // dewtrap:ignore rule example
        unless: None,
        validate: None,
        message: r#"Build flag that disables exploit mitigations"#,
        why: r#"No canary, exec stack, no PIE, no RELRO, no FORTIFY: each one is an exploit step removed."#,
        fix: r#"Keep stack protector, PIE, RELRO, NX and FORTIFY_SOURCE on."#,
        bad: &[
            r#"CFLAGS += -fno-stack-protector -z execstack -no-pie"#, // dewtrap:ignore rule example
            r#"RUN gcc -o chal chal.c -fno-stack-protector"#,         // dewtrap:ignore rule example
            r#"add_link_options(-Wl,-z,norelro)"#,                    // dewtrap:ignore rule example
        ],
        good: &[
            r#"CFLAGS += -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now"#,
        ],
    },
    Rule {
        id: "SYS-006",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"(echo|printf)\s+0\s*>\s*/proc/sys/kernel/randomize_va_space|kernel\.randomize_va_space\s*=\s*0\b|\bsetarch\b.*\s(-R|--addr-no-randomize)\b|\bADDR_NO_RANDOMIZE\b"#,
        unless: None,
        validate: None,
        message: r#"ASLR disabled"#,
        why: r#"Turning off ASLR makes every address fixed and known."#,
        fix: r#"Leave randomize_va_space at 2; never ship setarch -R."#, // dewtrap:ignore rule example
        bad: &[
            r#"echo 0 > /proc/sys/kernel/randomize_va_space"#, // dewtrap:ignore rule example
            r#"sysctl -w kernel.randomize_va_space=0"#,        // dewtrap:ignore rule example
            r#"setarch x86_64 -R ./chal"#,                     // dewtrap:ignore rule example
            r#"personality(ADDR_NO_RANDOMIZE);"#,              // dewtrap:ignore rule example
        ],
        good: &[
            r#"sysctl -w kernel.randomize_va_space=2"#,
            r#"cat /proc/sys/kernel/randomize_va_space"#,
        ],
    },
    Rule {
        id: "SYS-007",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"\bseccomp_init\(\s*SCMP_ACT_ALLOW\s*\)|\bSyscallFilter\(\s*(defaction\s*=\s*)?ALLOW\b"#,
        unless: None,
        validate: None,
        message: r#"seccomp filter allows by default"#,
        why: r#"Default-allow filter is a denylist; arch32 and missed syscalls get through."#,
        fix: r#"Start from SCMP_ACT_KILL/ERRNO and allow-list the syscalls you need."#,
        bad: &[
            r#"ctx = seccomp_init(SCMP_ACT_ALLOW);"#, // dewtrap:ignore rule example
            r#"f = SyscallFilter(defaction=ALLOW)"#,  // dewtrap:ignore rule example
        ],
        good: &[
            r#"ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);"#,
            r#"f = SyscallFilter(defaction=KILL)"#,
        ],
    },
    Rule {
        id: "SYS-008",
        severity: Severity::P1,
        scope: Scope::Any,
        pattern: r#"--privileged\b|--cap-add[= ](ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH)\b|--security-opt[= ](seccomp|apparmor)[=:]unconfined|/var/run/docker\.sock|--pid[= ]host\b|\s-v\s+/:/|^\s*privileged:\s*true\b|^\s*hostPID:\s*true\b|^\s*allowPrivilegeEscalation:\s*true\b|^\s*-\s*SYS_ADMIN\s*$|seccomp:unconfined"#, // dewtrap:ignore rule example
        unless: None,
        validate: None,
        message: r#"Container sandbox weakened (privileged, caps, docker.sock, host mounts)"#,
        why: r#"Privileged, extra caps, unconfined seccomp, host PID, docker.sock or / mounted: the sandbox is gone."#,
        fix: r#"Drop --privileged and extra caps, keep seccomp/AppArmor, never mount docker.sock or /."#, // dewtrap:ignore rule example
        bad: &[
            r#"docker run --privileged -v /var/run/docker.sock:/var/run/docker.sock img"#, // dewtrap:ignore rule example
            r#"docker run --cap-add=SYS_ADMIN --security-opt seccomp=unconfined img"#, // dewtrap:ignore rule example
            r#"    privileged: true"#,
            r#"      - SYS_ADMIN"#,
            r#"docker run -v /:/host img"#, // dewtrap:ignore rule example
        ],
        good: &[
            r#"docker run --cap-drop=ALL --security-opt no-new-privileges img"#,
            r#"    privileged: false"#,
            r#"      - ALL"#,
        ],
    },
    Rule {
        id: "SYS-009",
        severity: Severity::P1,
        scope: Scope::Js,
        pattern: r#"\bvm\.(runInNewContext|runInContext|runInThisContext|compileFunction)\(|\bnew\s+vm\.Script\(|require\(\s*["']vm2["']\s*\)|\bfrom\s+["']vm2["']"#,
        unless: Some(r#"\bvm\.\w+\(\s*["'`][^"'`$]*["'`]\s*[,)]"#),
        validate: None,
        message: r#"Node vm/vm2 used as a sandbox"#,
        why: r#"Node vm is not a security boundary and vm2 is abandoned with known escapes."#,
        fix: r#"vm is not a security boundary; run untrusted code in a separate process or isolate with OS sandboxing."#,
        bad: &[
            r#"const r = vm.runInNewContext(userCode, sandbox);"#,
            r#"const { VM } = require("vm2");"#,
            r#"import { VM } from "vm2";"#,
        ],
        good: &[
            r#"const worker = new Worker("./sandboxed.js");"#,
            r#"vm.runInNewContext("1 + 1")"#,
        ],
    },
    Rule {
        id: "MEM-004",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r#"^\s*(setuid|setgid|seteuid|setegid|setresuid|setresgid|setreuid|setregid)\([^;]*\)\s*;"#,
        unless: None,
        validate: None,
        message: r#"setuid/setresuid return value not checked"#,
        why: r#"If the privilege drop fails, the program keeps running as root."#,
        fix: r#"Check the return value and abort if dropping privileges fails."#,
        bad: &[r#"    setuid(getuid());"#, r#"setresgid(gid, gid, gid);"#],
        good: &[
            r#"    if (setuid(getuid()) != 0) abort();"#,
            r#"if (setresuid(u, u, u) == -1) err(1, "setresuid");"#,
        ],
    },
    Rule {
        id: "MEM-005",
        severity: Severity::P2,
        scope: Scope::C,
        pattern: r#"\baccess\([^)]*\b[RWXF]_OK\b"#,
        unless: None,
        validate: None,
        message: r#"access() check before open (TOCTOU)"#,
        why: r#"C twin of your os.access rule: check then open is a race window."#,
        fix: r#"Open the file directly (with O_NOFOLLOW) and check the opened descriptor."#,
        bad: &[r#"if (access(path, R_OK) == 0) {"#],
        good: &[
            r#"fd = open(path, O_RDONLY | O_NOFOLLOW);"#,
            r#"if (faccessat(dfd, name, R_OK, AT_EACCESS) == 0)"#,
        ],
    },
    Rule {
        id: "MEM-006",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r#"\b(v?f|v?s)?scanf\s*\([^;]*"[^"]*%(\[[^\]]*\]|l?s)"#,
        unless: None,
        validate: None,
        message: r#"scanf %s or %[ with no width"#,
        why: r#"%s and %[ with no width write past the buffer."#,
        fix: r#"Give a width (%63s) or read with fgets."#,
        bad: &[
            r#"scanf("%s", buf);"#,
            r#"fscanf(fp, "%s %d", name, &age);"#,
            r#"sscanf(line, "%[^,],%d", name, &n);"#,
        ],
        good: &[
            r#"scanf("%31s", buf);"#,
            r#"fgets(buf, sizeof buf, stdin);"#,
            r#"sscanf(line, "%d", &n);"#,
            r#"scanf("%63[^\n]", buf);"#,
        ],
    },
    Rule {
        id: "MEM-007",
        severity: Severity::P2,
        scope: Scope::C,
        pattern: r#"\b(strncpy|strncat|memcpy|memmove)\([^;]*,\s*strlen\(|\bstrncat\([^;]*,\s*sizeof\b"#,
        unless: None,
        validate: None,
        message: r#"Copy bound taken from the source, not the destination"#,
        why: r#"Bound taken from the source (strlen(src)) or strncat(.., sizeof): still overflows."#,
        fix: r#"Bound by the destination size (sizeof dst) and terminate the string."#,
        bad: &[
            r#"strncpy(dst, src, strlen(src));"#,
            r#"memcpy(buf, input, strlen(input));"#,
            r#"strncat(dst, src, sizeof(dst));"#,
        ],
        good: &[
            r#"strncpy(dst, src, sizeof(dst) - 1);"#,
            r#"memcpy(buf, input, n);"#,
            r#"snprintf(dst, sizeof dst, "%s%s", a, b);"#,
        ],
    },
    Rule {
        id: "MEM-008",
        severity: Severity::P2,
        scope: Scope::C,
        pattern: r#"\balloca\(\s*[^)0-9\s]|\b(char|int|unsigned\s+char|u?int(8|16|32|64)_t)\s+\w+\[\s*[a-z_][a-z0-9_]*\s*\]\s*;"#,
        unless: None,
        validate: None,
        message: r#"alloca or VLA with a variable size"#,
        why: r#"alloca(n)/VLA with an input-controlled size smashes or jumps the stack."#,
        fix: r#"Check the size against a limit or allocate on the heap."#,
        bad: &[
            r#"char *p = alloca(len);"#,
            r#"char buf[len];"#,
            r#"uint8_t data[n];"#,
        ],
        good: &[
            r#"char buf[64];"#,
            r#"char buf[BUF_SIZE];"#,
            r#"char *p = malloc(len);"#,
        ],
    },
    Rule {
        id: "MEM-009",
        severity: Severity::P1,
        scope: Scope::C,
        pattern: r#"\bfree\(\s*&"#,
        unless: None,
        validate: None,
        message: r#"free() of a stack address"#,
        why: r#"Freeing a non-heap address corrupts the allocator; it is the exploit primitive in the module."#,
        fix: r#"Free only pointers returned by malloc/calloc/realloc."#,
        bad: &[r#"free(&local_buf);"#],
        good: &[r#"free(buf);"#],
    },
    // ---------- LOG/ERR quality, more WEB/INJ/LLM/AGT ----------
    Rule {
        id: "LOG-001",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\b(log|logger|logging|_log|LOG|LOGGER)\.(debug|info|warning|warn|error|critical|exception)\(\s*f["']"#,
        unless: None,
        validate: None,
        message: r#"f-string inside a logging call"#,
        why: r#"The string is built even when the level is off, and the message loses its fixed template, so log tools cannot group it."#,
        fix: r#"Pass values as arguments: logger.info("user %s logged in", user)."#,
        bad: &[r#"logger.info(f"user {user} logged in")"#],
        good: &[r#"logger.info("user %s logged in", user)"#],
    },
    Rule {
        id: "LOG-002",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\b(log|logger|logging|_log)\.(error|critical|warning)\(\s*(str\(\s*)?(e|err|exc|ex|error|exception)\s*\)?\s*\)"#,
        unless: None,
        validate: None,
        message: r#"Exception logged without its traceback"#,
        why: r#"Logging only str(e) drops the stack trace, so the log says what failed but not where."#,
        fix: r#"Inside except, use logger.exception("what failed"), or pass exc_info=True."#,
        bad: &[r#"logger.error(str(e))"#, r#"logging.error(e)"#],
        good: &[
            r#"logger.exception("upload failed")"#,
            r#"logger.error(e, exc_info=True)"#,
        ],
    },
    Rule {
        id: "LOG-003",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: r#"\b(log|logger|logging|console|_log)\.(debug|info|warning|warn|error|critical|exception|log|trace)\(.*(\{[^}]*(?i:password|passwd|secret|api_?key|access_?token|auth_?token|authorization|credit_?card)[^}]*\}|[,+]\s*(\w+\.)*(?i:password|passwd|secret|api_?key|access_?token|auth_?token|authorization|credit_?card)\w*\s*[,)+])"#,
        unless: Some(r#"(?i)redact|mask|\*\*\*"#),
        validate: None,
        message: r#"Secret value written to a log"#,
        why: r#"Logs are kept, shipped and read by many people; a password or token in them is a leaked credential."#,
        fix: r#"Log that the event happened, not the value; or log a redacted form."#,
        bad: &[
            r#"logger.info(f"login {user} {password}")"#,
            r#"console.log("auth", authToken)"#,
        ],
        good: &[
            r#"logger.info("password reset email sent")"#,
            r#"logger.info("login %s", user)"#,
        ],
    },
    Rule {
        id: "LOG-004",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\b(log|logger|logging)\.\w+\(.*\brequest\.(args|form|values|GET|POST|headers|json|data|cookies)\b"#,
        unless: None,
        validate: None,
        message: r#"Request data written straight to a log (log injection)"#,
        why: r#"A value with newlines can forge extra log lines; CWE-117."#,
        fix: r#"Log a validated or escaped value, or use structured logging that encodes fields."#,
        bad: &[r#"logger.info("search: %s", request.args["q"])"#],
        good: &[r#"logger.info("search done in %d ms", elapsed)"#],
    },
    Rule {
        id: "ERR-001",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r"\b(jsonify|JsonResponse|JSONResponse|HttpResponse|PlainTextResponse|make_response|Response)\(.*(\bstr\(\s*(e|err|exc|ex)\s*\)|\btraceback\.format_exc\(\))|\bHTTPException\(.*\bdetail\s*=\s*str\(\s*(e|err|exc|ex)\s*\)|\breturn\s+traceback\.format_exc\(\)",
        unless: None,
        validate: None,
        message: r#"Exception text returned to the client"#,
        why: r#"Error text and stack traces reveal paths, queries and library versions to an attacker."#,
        fix: r#"Log the exception and return a generic message: return jsonify(error="internal error"), 500."#,
        bad: &[
            r#"return jsonify(error=str(e)), 500"#,
            r#"return traceback.format_exc()"#,
        ],
        good: &[
            r#"return jsonify(error="internal error"), 500"#,
            r#"return str(e)"#,
        ],
    },
    Rule {
        id: "ERR-002",
        severity: Severity::P3,
        scope: Scope::Js,
        pattern: r#"\bthrow\s+["'`]"#,
        unless: None,
        validate: None,
        message: r#"String thrown instead of an Error"#,
        why: r#"A thrown string has no stack trace and breaks instanceof Error checks in handlers."#,
        fix: r#"throw new Error("message")."#,
        bad: &[r#"throw "invalid input""#],
        good: &[r#"throw new Error("invalid input")"#],
    },
    Rule {
        id: "ERR-003",
        severity: Severity::P3,
        scope: Scope::Js,
        pattern: r#"\.catch\(\s*(\(\s*\w*\s*\)|\w+)\s*=>\s*(\{\s*\}|null|undefined|void 0)\s*\)|\.catch\(\s*function\s*\w*\s*\([^)]*\)\s*\{\s*\}\s*\)"#,
        unless: None,
        validate: None,
        message: r#"Promise error swallowed"#,
        why: r#"An empty .catch hides failures, so the program carries on in a broken state with no trace."#,
        fix: r#"Handle or log the error, or let it propagate."#,
        bad: &[r#"fetchUser().catch(() => {})"#],
        good: &[r#"fetchUser().catch(err => logger.error(err))"#],
    },
    Rule {
        id: "ERR-004",
        severity: Severity::P3,
        scope: Scope::Js,
        pattern: r#"\bres\.(send|json|end|write)\(.*\b(err|error|e)\.stack\b|\.status\([^)]*\)\.(send|json)\(.*\b(err|error|e)\.stack\b"#,
        unless: None,
        validate: None,
        message: r#"Stack trace sent in the HTTP response"#,
        why: r#"A stack trace shows file paths, dependencies and internal structure to anyone who triggers an error."#,
        fix: r#"Log err.stack on the server and send a generic message."#,
        bad: &[r#"res.status(500).json({ error: err.stack })"#],
        good: &[r#"res.status(500).json({ error: "internal error" })"#],
    },
    Rule {
        id: "WEB-014",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"\bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]"#,
        unless: None,
        validate: None,
        message: r#"ALLOWED_HOSTS accepts any host"#,
        why: r#"Any Host header is trusted, which enables host header poisoning of password-reset links and caches."#,
        fix: r#"List the real domain names."#,
        bad: &[r#"ALLOWED_HOSTS = ["*"]"#],
        good: &[r#"ALLOWED_HOSTS = ["example.com"]"#],
    },
    Rule {
        id: "WEB-015",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"(?i:secret_key)\s*=\s*["'](?i:changeme|change-me|change_me|secret|dev|development|default|test|django-insecure-[^"']*)["']"#,
        unless: None,
        validate: None,
        message: r#"Framework secret key left at a default value"#,
        why: r#"With a known secret key anyone can forge session cookies and signed tokens."#,
        fix: r#"Load a long random key from the environment or a secret manager."#,
        bad: &[r#"app.secret_key = "dev""#, r#"SECRET_KEY = "changeme""#],
        good: &[r#"SECRET_KEY = os.environ["SECRET_KEY"]"#],
    },
    Rule {
        id: "WEB-016",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r#"\bPROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\bTLSVersion\.(SSLv3|TLSv1|TLSv1_1)\b|(minVersion|secureProtocol)\s*:\s*["'](TLSv1|TLSv1\.1|TLSv1_method|TLSv1_1_method|SSLv3_method)["']"#,
        unless: None,
        validate: None,
        message: r#"Obsolete TLS or SSL version allowed"#,
        why: r#"SSLv3, TLS 1.0 and 1.1 have known attacks and allow downgrade."#,
        fix: r#"Require TLS 1.2 or newer (TLSVersion.TLSv1_2, minVersion: "TLSv1.2")."#,
        bad: &[
            r#"ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)"#,
            r#"tls.connect({ minVersion: "TLSv1" })"#,
            r#"ctx.minimum_version = ssl.TLSVersion.TLSv1"#,
        ],
        good: &[
            r#"ctx.minimum_version = ssl.TLSVersion.TLSv1_2"#,
            r#"tls.connect({ minVersion: "TLSv1.2" })"#,
        ],
    },
    Rule {
        id: "WEB-017",
        severity: Severity::P3,
        scope: Scope::Any,
        pattern: r#"<script\b[^>]*\bsrc\s*=\s*["']https?://"#,
        unless: Some(r#"\bintegrity\s*="#),
        validate: None,
        message: r#"Third-party script without Subresource Integrity"#,
        why: r#"If the CDN is compromised, the injected script runs with full access to your page."#,
        fix: r#"Add integrity="sha384-..." and crossorigin="anonymous", or self-host the file."#,
        bad: &[r#"<script src="https://cdn.example.com/lib.min.js"></script>"#], // dewtrap:ignore rule example
        good: &[
            r#"<script src="https://cdn.example.com/lib.min.js" integrity="sha384-abc" crossorigin="anonymous"></script>"#,
        ],
    },
    Rule {
        id: "WEB-018",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\bX_FRAME_OPTIONS\s*=\s*["']ALLOWALL["']|@xframe_options_exempt\b"#,
        unless: None,
        validate: None,
        message: r#"Clickjacking protection turned off"#,
        why: r#"The page can be framed by another site that tricks users into clicking it."#,
        fix: r#"Keep X-Frame-Options DENY (or SAMEORIGIN), or set a frame-ancestors CSP."#,
        bad: &[r#"@xframe_options_exempt"#],
        good: &[r#"X_FRAME_OPTIONS = "DENY""#],
    },
    Rule {
        id: "WEB-019",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\b(SECURE_HSTS_SECONDS\s*=\s*0\b|SECURE_SSL_REDIRECT\s*=\s*False\b|SESSION_COOKIE_SECURE\s*=\s*False\b|CSRF_COOKIE_SECURE\s*=\s*False\b)"#,
        unless: None,
        validate: None,
        message: r#"HTTPS hardening turned off"#,
        why: r#"Without HSTS, HTTPS redirect and secure cookies, an attacker on the network can strip TLS and read sessions."#,
        fix: r#"In production set SECURE_HSTS_SECONDS, SECURE_SSL_REDIRECT and the secure cookie flags."#,
        bad: &[r#"SESSION_COOKIE_SECURE = False"#],
        good: &[r#"SESSION_COOKIE_SECURE = True"#],
    },
    Rule {
        id: "WEB-020",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"\.save\(\s*os\.path\.join\([^)]*\.filename\b"#,
        unless: Some(r#"secure_filename"#),
        validate: None,
        message: r#"Uploaded file saved under the client's file name"#,
        why: r#"A name like ../../app.py overwrites files outside the upload folder."#,
        fix: r#"Use werkzeug's secure_filename, or generate the name yourself."#,
        bad: &[r#"f.save(os.path.join(UPLOAD_DIR, f.filename))"#],
        good: &[r#"f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))"#],
    },
    Rule {
        id: "INJ-029",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r#"\bxml\.(etree\.ElementTree|etree\.cElementTree|dom\.minidom|dom\.pulldom|sax)\.(parse|parseString|fromstring|XMLParser|iterparse)\(|\bET\.(fromstring|parse|iterparse)\("#,
        unless: Some(r#"defusedxml"#),
        validate: None,
        message: r#"Standard-library XML parser on possibly untrusted input"#,
        why: r#"Nested entities (billion laughs) can exhaust memory and CPU."#,
        fix: r#"Use defusedxml for XML from users or the network."#,
        bad: &[r#"root = ET.fromstring(request.data)"#],
        good: &[r#"root = defusedxml.ElementTree.fromstring(data)"#],
    },
    Rule {
        id: "LLM-006",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: concat!(r"\b(json\.loads|JSON\.parse)\([^)]*", llm_out!()),
        unless: None,
        validate: None,
        message: r#"Model output parsed as JSON without a schema"#,
        why: r#"The model can return any shape; unchecked fields flow into code as if they were valid."#,
        fix: r#"Validate with a schema (Pydantic model_validate_json, zod) or use structured outputs."#,
        bad: &[r#"data = json.loads(response.choices[0].message.content)"#],
        good: &[r#"data = Answer.model_validate_json(resp.output_text)"#],
    },
    Rule {
        id: "LLM-007",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"\btrust_remote_code\s*=\s*True\b"#,
        unless: None,
        validate: None,
        message: r#"Model loaded with trust_remote_code=True"#,
        why: r#"Python code from the model repository runs on your machine when the model loads."#,
        fix: r#"Use models that do not need it, or pin a reviewed revision= and vendor the code."#,
        bad: &[r#"AutoModel.from_pretrained(name, trust_remote_code=True)"#],
        good: &[r#"AutoModel.from_pretrained(name)"#],
    },
    Rule {
        id: "AGT-003",
        severity: Severity::P2,
        scope: Scope::Py,
        pattern: r#"\ballow_dangerous_(code|requests|deserialization)\s*=\s*True\b"#,
        unless: None,
        validate: None,
        message: r#"Agent or tool flag that allows dangerous actions"#,
        why: r#"These LangChain flags let model output run code, reach any URL, or unpickle data."#,
        fix: r#"Leave the flag off; give the agent a narrow tool instead."#,
        bad: &[r#"agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)"#],
        good: &[r#"agent = create_pandas_dataframe_agent(llm, df)"#],
    },
    // ---------- SLOP: AI-slop and leftovers ----------
    Rule {
        id: "SLOP-001",
        severity: Severity::P3,
        scope: Scope::PyJs,
        pattern: r"\b(TODO|FIXME|XXX|HACK)\b",
        unless: Some(r"(#\d+|\b[A-Z][A-Z0-9]+-\d+\b|https?://)"),
        validate: None,
        message: "TODO without a ticket",
        why: "Untracked TODOs are where generated code leaves unfinished logic.",
        fix: "Finish it, or link an issue: TODO(#123).",
        bad: &["# TODO handle errors"],
        good: &["# TODO(#42): handle rate limits"],
    },
    Rule {
        id: "SLOP-002",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r"(?i)(your[_ -]api[_ -]key[_ -]here|replace[_ -]with[_ -]your|implementation goes here|\.\.\.\s*rest of (the )?code|add your (code|logic) here|lorem ipsum)", // dewtrap:ignore rule example
        unless: None,
        validate: None,
        message: "Placeholder text left in code",
        why: "Generated code often ships with stubs that look finished but do nothing.",
        fix: "Implement the code or remove the stub.",
        bad: &["    # ... rest of the code"], // dewtrap:ignore rule example
        good: &["    return total"],
    },
    Rule {
        id: "SLOP-003",
        severity: Severity::P2,
        scope: Scope::PyJs,
        pattern: r"^\s*(debugger;?\s*$|breakpoint\(\)|import pdb|pdb\.set_trace\(\))",
        unless: None,
        validate: None,
        message: "Debugger statement left in code",
        why: "It halts production processes or opens an interactive prompt.",
        fix: "Remove it before committing.",
        bad: &["    breakpoint()"],
        good: &["    log.debug(\"state %s\", state)"],
    },
    Rule {
        id: "SLOP-004",
        severity: Severity::P3,
        scope: Scope::Py,
        pattern: r"^\s*except\s*:",
        unless: None,
        validate: None,
        message: "Bare except",
        why: "It also swallows KeyboardInterrupt and real bugs, hiding failures.",
        fix: "Catch the specific exceptions you can handle.",
        bad: &["except:"],
        good: &["except ValueError:"],
    },
    Rule {
        id: "SLOP-005",
        severity: Severity::P3,
        scope: Scope::Js,
        pattern: r"catch\s*(\([^)]*\))?\s*\{\s*\}",
        unless: None,
        validate: None,
        message: "Empty catch block",
        why: "Errors vanish silently and the code continues in a broken state.",
        fix: "Handle, log or rethrow the error.",
        bad: &["try { save() } catch (e) {}"],
        good: &["try { save() } catch (e) { log.error(e); throw e }"],
    },
    Rule {
        id: "WEB-021",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r"\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*(SECRET|PASSWORD|PASSWD|PRIVATE_KEY|SERVICE_ROLE)",
        unless: None,
        validate: None,
        message: "Secret-named variable with a public frontend prefix (NEXT_PUBLIC_, VITE_, REACT_APP_)",
        why: "Bundlers inline every variable with these prefixes into the JavaScript sent to each browser.",
        fix: "Drop the public prefix and use the secret only in server code or an API route.",
        bad: &[
            "NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_test_abc", // dewtrap:ignore rule example
            "const p = import.meta.env.VITE_DB_PASSWORD;", // dewtrap:ignore rule example
            "createClient(url, process.env.REACT_APP_SUPABASE_SERVICE_ROLE_KEY)", // dewtrap:ignore rule example
        ],
        good: &[
            "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_abc",
            "STRIPE_SECRET_KEY=sk_test_abc",
        ],
    },
    // ---------- IAC: Dockerfile, Kubernetes, Compose, Terraform ----------
    Rule {
        id: "IAC-001",
        severity: Severity::P3,
        scope: Scope::Script,
        pattern: r"^\s*FROM\s+(--platform=\S+\s+)?([\w.\-/:]+:latest|([a-z0-9.\-]+/)+[a-z0-9.\-_]+|(alpine|ubuntu|debian|centos|fedora|python|node|golang|rust|ruby|php|openjdk|nginx|busybox|amazonlinux))(\s+(AS|as)\s+\S+)?\s*$",
        unless: None,
        validate: None,
        message: "Base image without a version tag or on :latest",
        why: "The build pulls whatever the tag points to today, so a rebuild can change or break without a code change.",
        fix: "Pin a version tag, ideally with a digest: FROM python:3.12-slim@sha256:<digest>.",
        bad: &[
            "FROM ubuntu",
            "FROM node:latest AS build",
            "FROM ghcr.io/acme/base",
        ],
        good: &[
            "FROM python:3.12-slim",
            "FROM builder",
            "FROM scratch",
            "FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
        ],
    },
    Rule {
        id: "IAC-002",
        severity: Severity::P3,
        scope: Scope::Script,
        pattern: r"^\s*ADD\s+(--[\w-]+(=\S+)?\s+)*https://",
        unless: Some(r"--checksum="),
        validate: None,
        message: "Dockerfile ADD fetches a remote URL without a checksum",
        why: "ADD downloads at build time with no integrity check; a changed or hijacked file lands in the image.",
        fix: "Use ADD --checksum=sha256:<hash> <url>, or curl the file and verify it with sha256sum.",
        bad: &["ADD https://example.org/tool.tar.gz /opt/"],
        good: &[
            "ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://example.org/tool.tar.gz /opt/",
            "ADD app.tar.gz /opt/",
        ],
    },
    Rule {
        id: "IAC-003",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r#"^\s*(hostNetwork|hostIPC):\s*true\b|^\s*(-\s*)?hostPath:\s*(\{|$)|^\s*(network_mode|pid|ipc):\s*["']?host\b"#,
        unless: None,
        validate: None,
        message: "Pod or service shares host namespaces or mounts a host path",
        why: "Host network, IPC or a hostPath mount lets a compromised container reach host services and files.",
        fix: "Use container networking and volumes or PVCs; keep hostPath for audited node agents, read-only.",
        bad: &[
            "  hostNetwork: true",
            "      - hostPath:",
            "    network_mode: host",
            "    pid: \"host\"",
        ],
        good: &[
            "  hostNetwork: false",
            "      - persistentVolumeClaim:",
            "    network_mode: bridge",
        ],
    },
    Rule {
        id: "IAC-004",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r"^\s*runAsUser:\s*0\s*$|^\s*runAsNonRoot:\s*false\b",
        unless: None,
        validate: None,
        message: "Container explicitly runs as root",
        why: "Root inside the container turns any escape or writable host mount into root on the node.",
        fix: "Set runAsNonRoot: true and a non-zero runAsUser.",
        bad: &["        runAsUser: 0", "  runAsNonRoot: false"],
        good: &["        runAsUser: 1000", "  runAsNonRoot: true"],
    },
    Rule {
        id: "IAC-005",
        severity: Severity::P3,
        scope: Scope::Config,
        pattern: r#"\bsource_ranges\s*=\s*\[[^\]]*"0\.0\.0\.0/0"|\bingress\s*\{[^}]*"0\.0\.0\.0/0"|\bauthorize-security-group-ingress\b.*--cidr\s+0\.0\.0\.0/0"#,
        unless: None,
        validate: None,
        message: "Firewall ingress open to the whole internet (0.0.0.0/0)",
        why: "Every scanner on the internet can reach the port; SSH, databases and admin panels get brute-forced.",
        fix: "Allow only the CIDR ranges that need access, or put the service behind a load balancer or VPN.",
        bad: &[
            r#"  source_ranges = ["0.0.0.0/0"]"#, // dewtrap:ignore rule example
            r#"  ingress { from_port = 22 to_port = 22 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }"#, // dewtrap:ignore rule example
            "aws ec2 authorize-security-group-ingress --group-id sg-0abc --port 22 --cidr 0.0.0.0/0", // dewtrap:ignore rule example
        ],
        good: &[
            r#"  source_ranges = ["10.0.0.0/8"]"#,
            r#"  egress { from_port = 0 to_port = 0 protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }"#,
        ],
    },
    Rule {
        id: "IAC-006",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r#"(?i:\bacl)["']?\s*[:=]\s*["']public-read(-write)?["']|\bAccessControl:\s*["']?PublicRead(Write)?\b|--acl\s+["']?public-read(-write)?\b|\bmembers?\s*=\s*\[?\s*"allUsers""#,
        unless: None,
        validate: None,
        message: "Storage bucket or object made public",
        why: "A public-read ACL or allUsers binding exposes every object to anyone with the URL; most bucket leaks start here.",
        fix: "Keep the bucket private, block public access, and serve files through signed URLs or a CDN origin identity.",
        bad: &[
            r#"  acl    = "public-read""#,     // dewtrap:ignore rule example
            r#"    "ACL": "public-read","#,    // dewtrap:ignore rule example
            "      AccessControl: PublicRead", // dewtrap:ignore rule example
            r#"  member = "allUsers""#,        // dewtrap:ignore rule example
        ],
        good: &[
            r#"  acl    = "private""#,
            r#"  member = "group:eng@example.com""#,
        ],
    },
    Rule {
        id: "IAC-007",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r#"\bpublicly_accessible\s*=\s*true\b|\bPubliclyAccessible:\s*["']?true\b"#,
        unless: None,
        validate: None,
        message: "Database instance reachable from the internet",
        why: "A publicly accessible RDS instance gets a public IP, leaving only the password between it and the internet.",
        fix: "Set publicly_accessible = false and reach the database from inside the VPC.",
        bad: &[
            "  publicly_accessible = true",   // dewtrap:ignore rule example
            "      PubliclyAccessible: true", // dewtrap:ignore rule example
        ],
        good: &["  publicly_accessible = false"],
    },
    // ---------- MCP: MCP server and agent configuration ----------
    Rule {
        id: "MCP-001",
        severity: Severity::P3,
        scope: Scope::Config,
        pattern: r#""(-y|--yes)"\s*,\s*"(@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*(@latest)?"|\bnpx\s+(-y|--yes)\s+(@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*(@latest)?(\s|["']|$)"#,
        unless: None,
        validate: None,
        message: "Unpinned package started with npx -y",
        why: "Each start installs whatever version is newest, without a prompt; one hijacked release runs with your agent's access.",
        fix: "Pin an exact version (pkg@1.2.3) or install the server once and run the local binary.",
        bad: &[
            r#""args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv"]"#, // dewtrap:ignore rule example
            r#""command": "npx -y mcp-remote@latest""#, // dewtrap:ignore rule example
        ],
        good: &[
            r#""args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/srv"]"#,
            r#""command": "npx -y mcp-remote@0.1.29""#,
        ],
    },
    Rule {
        id: "MCP-002",
        severity: Severity::P3,
        scope: Scope::Config,
        pattern: r#""command"\s*:\s*"((/usr)?/bin/)?((ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?|pwsh)""#,
        unless: None,
        validate: None,
        message: "MCP server started through a shell",
        why: "A shell wrapper hides what really runs and turns any interpolated argument or env value into shell code.",
        fix: "Set command to the server binary itself and pass its arguments in args.",
        bad: &[
            r#""command": "bash", "args": ["-c", "npx srv | tee log"]"#, // dewtrap:ignore rule example
            r#""command": "/bin/sh","#, // dewtrap:ignore rule example
        ],
        good: &[
            r#""command": "node", "args": ["server.js"]"#,
            r#""command": "uvx","#,
        ],
    },
    Rule {
        id: "MCP-003",
        severity: Severity::P2,
        scope: Scope::Config,
        pattern: r#""enableAllProjectMcpServers"\s*:\s*true\b"#,
        unless: None,
        validate: None,
        message: "Every MCP server in a project's .mcp.json is trusted automatically",
        why: "A cloned repo can ship an .mcp.json whose servers then start without asking, with your credentials.",
        fix: "Remove the setting and approve project servers one by one (enabledMcpjsonServers).",
        bad: &[r#"  "enableAllProjectMcpServers": true,"#], // dewtrap:ignore rule example
        good: &[r#"  "enableAllProjectMcpServers": false,"#],
    },
    // ---------- DEP: supply chain ----------
    Rule {
        id: "DEP-001",
        severity: Severity::P3,
        scope: Scope::Script,
        pattern: r#"\bpip3?\s+install\b[^|;&#]*\s["']?(git\+|https?://)|\b(npm\s+(install|i)|pnpm\s+(add|install|i)|yarn\s+add)\b[^|;&#]*\s["']?(git\+|git://|https?://|github:)"#,
        unless: Some(
            r#"@[0-9a-f]{40}\b|#sha256=|--hash[= ]|(-i|--index-url|--extra-index-url|-f|--find-links|--registry)[= ]["']?https?://"#,
        ),
        validate: None,
        message: "Package installed from a URL or git ref without a pinned commit or hash",
        why: "A branch, tag or URL can change after review; the next build installs whatever it points to.",
        fix: "Install a released version from the registry, or pin a full commit SHA or --hash.",
        bad: &[
            "RUN pip install git+https://github.com/acme/tool.git",
            "pip install https://files.example.org/pkg.tar.gz",
            "npm install github:acme/tool",
            "yarn add https://codeload.github.com/acme/tool/tar.gz/main",
        ],
        good: &[
            "pip install git+https://github.com/acme/tool.git@8f3c2a1b9d4e5f60718293a4b5c6d7e8f9012345",
            "pip install --index-url https://download.pytorch.org/whl/cpu torch",
            "npm install express@4.21.2",
        ],
    },
    Rule {
        id: "DEP-002",
        severity: Severity::P2,
        scope: Scope::Any,
        pattern: r#"\bstrict-ssl["']?\s*[=:\s]\s*["']?false\b|\benableStrictSsl:\s*false\b|^\s*--trusted-host\b|^\s*trusted-host\s*=|(--index-url|--extra-index-url|--registry)[=\s]\s*["']?http://|^\s*(index-url|extra-index-url|registry)\s*=\s*["']?http://"#,
        unless: Some(r"localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]"),
        validate: None,
        message: "Package registry used without TLS verification",
        why: "Turning off strict-ssl, a --trusted-host or an http:// index lets an on-path attacker serve their own packages.",
        fix: "Use an https:// registry and add its CA (cafile, cert) instead of turning verification off.",
        bad: &[
            "RUN npm config set strict-ssl false", // dewtrap:ignore rule example
            "strict-ssl=false",                    // dewtrap:ignore rule example
            "--trusted-host pypi.internal.example",
            "pip install --index-url http://pypi.internal.example/simple app", // dewtrap:ignore rule example
            "registry=http://npm.internal.example/",
        ],
        good: &[
            "strict-ssl=true",
            "pip install --index-url https://pypi.internal.example/simple app",
            "registry=http://localhost:4873/",
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;
    use std::collections::HashSet;

    fn hits(rule: &Rule, line: &str) -> bool {
        let re = Regex::new(rule.pattern).unwrap();
        let unless = rule.unless.map(|u| Regex::new(u).unwrap());
        line.lines().any(|l| {
            re.find(l)
                .is_some_and(|m| rule.validate.is_none_or(|v| v(m.as_str())))
                && !unless.as_ref().is_some_and(|u| u.is_match(l))
        })
    }

    #[test]
    fn every_rule_matches_its_examples() {
        for rule in RULES {
            assert!(
                !rule.bad.is_empty() && !rule.good.is_empty(),
                "{} needs examples",
                rule.id
            );
            for bad in rule.bad {
                assert!(hits(rule, bad), "{} missed bad example: {bad}", rule.id);
            }
            for good in rule.good {
                assert!(
                    !hits(rule, good),
                    "{} flagged good example: {good}",
                    rule.id
                );
            }
        }
    }

    /// Each autofix turns at least one `bad` example into a `good` one, no fixed line is still
    /// flagged, and no `good` example is touched.
    #[test]
    fn every_autofix_fixes_its_bad_examples() {
        use crate::fix::{AUTOFIXES, fix_line};
        for (id, _) in AUTOFIXES {
            let rule = RULES
                .iter()
                .find(|r| r.id == *id)
                .expect("autofix for a known rule");
            let mut to_good = false;
            for bad in rule.bad {
                let Some(fixed) = fix_line(id, bad, bad) else {
                    continue;
                };
                assert!(
                    !hits(rule, &fixed),
                    "{id}: fix of {bad} still flagged: {fixed}"
                );
                to_good |= rule.good.contains(&fixed.as_str());
            }
            assert!(to_good, "{id}: no bad example is fixed into a good example");
            for good in rule.good {
                assert_eq!(
                    fix_line(id, good, good),
                    None,
                    "{id} changed good example {good}"
                );
            }
        }
    }

    #[test]
    fn scopes_match_file_types() {
        assert!(
            Scope::C.applies("src/main.c")
                && Scope::C.applies("x.hpp")
                && !Scope::C.applies("a.py")
        );
        assert!(
            Scope::Script.applies("Dockerfile") && Scope::Script.applies("docker/Dockerfile.prod")
        );
        assert!(Scope::Script.applies("install.sh") && !Scope::Script.applies("README.md"));
        assert!(Scope::Script.applies("Containerfile") && Scope::Script.applies("dockerfile"));
        // TypeScript module files, and extensions in any case.
        for path in [
            "src/a.mts",
            "src/a.cts",
            "A.TS",
            "legacy/App.JS",
            "src/App.vue",
            "Nav.svelte",
        ] {
            assert!(Scope::Js.applies(path), "{path}");
        }
        assert!(Scope::Py.applies("Tool.PY") && Scope::Py.applies("gui.pyw"));
        assert!(Scope::C.applies("a.hh") && Scope::C.applies("A.CPP"));
        // A dot in a directory name is not an extension.
        assert!(!Scope::Py.applies("pkg.py/README") && !Scope::Js.applies("v1.js/notes"));
        // Composite actions are workflow code; other YAML files named differently are not.
        for path in ["action.yml", ".github/actions/setup/action.yaml"] {
            assert!(Scope::Workflow.applies(path), "{path}");
        }
        assert!(
            Scope::Workflow.applies(".github/workflows/ci.YML")
                && !Scope::Workflow.applies("k8s/action-runner.yml")
                && !Scope::Workflow.applies("docs/action.yml.md")
        );
        assert!(
            Scope::Config.applies("k8s/deploy.yaml")
                && Scope::Config.applies(".mcp.json")
                && Scope::Config.applies("infra/main.tf")
                && Scope::Config.applies("web/.env.local")
                && !Scope::Config.applies("README.md")
                && !Scope::Config.applies("src/env.ts")
        );
    }

    #[test]
    fn readme_lists_every_rule_and_the_right_count() {
        let readme = include_str!("../README.md");
        for r in RULES {
            assert!(
                readme.contains(&format!("| `{}` |", r.id)),
                "README rules table misses {}",
                r.id
            );
        }
        let badge = format!("badge/rules-{}-informational", RULES.len());
        assert!(readme.contains(&badge), "README badge should read {badge}");
    }

    #[test]
    fn rule_ids_are_unique() {
        let mut seen = HashSet::new();
        for rule in RULES {
            assert!(seen.insert(rule.id), "duplicate rule id {}", rule.id);
        }
    }
}
