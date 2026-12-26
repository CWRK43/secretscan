//! SecretScan — fast local secret scanner.
//!
//! Scans files, directories and stdin for leaked API keys, tokens and
//! credentials. Standard library only: no regex engine, no network, the
//! secret itself is never printed (output is always masked).

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_MAX_SIZE: u64 = 10 * 1024 * 1024;
const DEFAULT_ENTROPY: f64 = 4.5;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".svn",
    ".hg",
    "__pycache__",
];
const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "gz", "tar", "xz", "7z", "rar",
    "exe", "dll", "so", "dylib", "bin", "class", "jar", "mp3", "mp4", "mov", "woff", "woff2",
    "ttf", "otf", "eot", "db", "sqlite",
];

#[derive(Debug, Clone)]
struct Finding {
    path: String,
    line: usize,
    column: usize,
    rule: &'static str,
    masked: String,
    // byte range in the file content, for --redact; never printed
    start: usize,
    end: usize,
}

#[derive(Debug, Clone)]
struct Options {
    paths: Vec<String>,
    json: bool,
    redact: bool,
    entropy: f64,
    max_size: u64,
    include_binary: bool,
    no_gitignore: bool,
    allowlist: Option<PathBuf>,
    exts: Option<HashSet<String>>,
}

/// ANSI styling for human output. Colour is used only when the stream is a
/// terminal, `NO_COLOR` is unset (any value disables it, per no-color.org)
/// and `TERM` is not `dumb`. Piped/redirected output and `--json` are never
/// coloured, so scripts and CI logs stay plain and parseable.
#[derive(Clone, Copy)]
struct Style {
    color: bool,
}

fn color_enabled(is_tty: bool) -> bool {
    is_tty
        && env::var_os("NO_COLOR").is_none()
        && env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

impl Style {
    fn stdout() -> Self {
        Style {
            color: color_enabled(io::stdout().is_terminal()),
        }
    }
    fn stderr() -> Self {
        Style {
            color: color_enabled(io::stderr().is_terminal()),
        }
    }
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn amber(&self, text: &str) -> String {
        self.paint("1;38;2;255;180;84", text)
    }
    fn coral(&self, text: &str) -> String {
        self.paint("1;38;2;255;122;89", text)
    }
    fn mint(&self, text: &str) -> String {
        self.paint("38;2;94;224;192", text)
    }
    fn muted(&self, text: &str) -> String {
        self.paint("38;2;185;196;232", text)
    }
    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }
}

fn usage(style: Style) -> String {
    let rule = style.muted(&"─".repeat(58));
    format!(
        "{mark} {title} {version} {dash} fast local secret scanner
{rule}
Finds leaked API keys, tokens and credentials in files, folders and stdin.
Local only, no network; secrets are always masked, never printed in full.

{usage_h}
    secretscan [OPTIONS] [PATH...]

PATH may be a file, a directory (scanned recursively) or \"-\" for stdin.
With no PATH, the current directory is scanned.

{options_h}
    --json              Machine-readable JSON output
    --redact            Replace secrets in place with ***REDACTED***
                        (a .bak backup is written next to each changed file)
    --entropy <FLOAT>   High-entropy threshold in bits/char (default 4.5)
    --max-size <BYTES>  Skip files larger than this (default 10485760)
    --ext <LIST>        Only scan these extensions, comma-separated (e.g. rs,py,env)
    --allowlist <FILE>  File with one allowed substring per line
                        (default: .secretscanignore if present)
    --include-binary    Scan binary-looking files too
    --no-gitignore      Do not honour simple .gitignore patterns
    -h, --help          Show this help
    -V, --version       Show version

{examples_h}
    secretscan .                  scan the current directory
    secretscan --json src/        JSON output for CI
    cat file.txt | secretscan -   scan stdin

{env_h}
    NO_COLOR            Disable coloured output (colour is also off
                        automatically when output is not a terminal)

{exit_h}
    0  ✓ no secrets found
    1  ⚠ secrets found
    2  ✗ usage or I/O error

{rule}
Secrets are always masked in output; the full value is never printed.",
        mark = style.coral("◆"),
        title = style.bold("secretscan"),
        version = style.muted(VERSION),
        dash = style.muted("—"),
        rule = rule,
        usage_h = style.amber("USAGE:"),
        options_h = style.amber("OPTIONS:"),
        examples_h = style.amber("EXAMPLES:"),
        env_h = style.amber("ENVIRONMENT:"),
        exit_h = style.amber("EXIT CODES:"),
    )
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        paths: Vec::new(),
        json: false,
        redact: false,
        entropy: DEFAULT_ENTROPY,
        max_size: DEFAULT_MAX_SIZE,
        include_binary: false,
        no_gitignore: false,
        allowlist: None,
        exts: None,
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let take = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("missing value for {a}"))
        };
        match a.as_str() {
            "--json" => o.json = true,
            "--redact" => o.redact = true,
            "--include-binary" => o.include_binary = true,
            "--no-gitignore" => o.no_gitignore = true,
            "--entropy" => {
                let v = take(&mut i)?;
                o.entropy = v
                    .parse()
                    .map_err(|_| format!("invalid --entropy value: {v}"))?;
                if !(0.0..=8.0).contains(&o.entropy) {
                    return Err("--entropy must be between 0 and 8".into());
                }
            }
            "--max-size" => {
                let v = take(&mut i)?;
                o.max_size = v
                    .parse()
                    .map_err(|_| format!("invalid --max-size value: {v}"))?;
            }
            "--ext" => {
                let v = take(&mut i)?;
                o.exts = Some(
                    v.split(',')
                        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
            }
            "--allowlist" => o.allowlist = Some(PathBuf::from(take(&mut i)?)),
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            s => o.paths.push(s.to_string()),
        }
        i += 1;
    }
    if o.paths.is_empty() {
        o.paths.push(".".into());
    }
    Ok(o)
}

// ---------- masking ----------

fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "********".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail} ({} chars)", chars.len())
}

// ---------- character helpers ----------

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

/// Length of the run of `pred` bytes starting at `start`.
fn run_len(bytes: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut n = 0;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn boundary_before(bytes: &[u8], start: usize) -> bool {
    start == 0 || !bytes[start - 1].is_ascii_alphanumeric()
}

// ---------- entropy ----------

fn shannon_entropy(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in s {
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

fn looks_like_hash_or_uuid(tok: &str) -> bool {
    let b = tok.as_bytes();
    // UUID 8-4-4-4-12 hex
    if tok.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b.iter()
            .enumerate()
            .all(|(i, &c)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())
    {
        return true;
    }
    // pure hex of hash lengths (md5/sha1/sha256/sha512, git short/long)
    if matches!(tok.len(), 32 | 40 | 56 | 64 | 96 | 128) && b.iter().all(|c| c.is_ascii_hexdigit())
    {
        return true;
    }
    false
}

fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    [
        "example",
        "placeholder",
        "your_",
        "your-",
        "changeme",
        "change_me",
        "xxxx",
        "todo",
        "redacted",
        "dummy",
        "sample",
        "test1234",
        "password123",
        "letmein",
        "insert",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "env(",
        "getenv",
        "null",
        "none",
        "undefined",
        "true",
        "false",
        "default",
        "secret123",
    ]
    .iter()
    .any(|p| l.contains(p))
        || v.chars().all(|c| c == v.chars().next().unwrap_or(' '))
}

// ---------- detectors ----------

struct Hit {
    rule: &'static str,
    start: usize,
    end: usize,
}

/// Prefix detectors: (rule, prefix, min extra token chars, char predicate id)
fn prefix_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // (rule, prefixes, min_tail, tail charset: 0=alnum 1=alnum_- 2=alnum_-.)
    let specs: &[(&str, &[&str], usize, u8)] = &[
        ("aws-access-key", &["AKIA", "ASIA", "ABIA", "ACCA"], 16, 0),
        ("gcp-api-key", &["AIza"], 35, 1),
        (
            "github-token",
            &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
            36,
            0,
        ),
        ("github-fine-grained-pat", &["github_pat_"], 59, 1),
        ("gitlab-token", &["glpat-"], 20, 1),
        (
            "slack-token",
            &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
            10,
            2,
        ),
        ("stripe-secret-key", &["sk_live_", "rk_live_"], 16, 0),
        ("openai-api-key", &["sk-proj-"], 20, 1),
        ("anthropic-api-key", &["sk-ant-"], 20, 1),
        ("sendgrid-api-key", &["SG."], 22, 2),
        ("npm-token", &["npm_"], 36, 0),
        ("pypi-token", &["pypi-"], 50, 1),
        ("private-key-block", &["-----BEGIN"], 0, 0),
    ];
    let text = bytes;
    for (rule, prefixes, min_tail, charset) in specs {
        for prefix in *prefixes {
            let p = prefix.as_bytes();
            let mut from = 0;
            while let Some(pos) = find_subslice(&text[from..], p) {
                let start = from + pos;
                from = start + p.len();
                if !boundary_before(text, start) && *rule != "private-key-block" {
                    continue;
                }
                if *rule == "private-key-block" {
                    // require "... PRIVATE KEY-----"
                    let window_end = (start + 64).min(text.len());
                    let window = &text[start..window_end];
                    if let Some(k) = find_subslice(window, b"PRIVATE KEY-----") {
                        hits.push(Hit {
                            rule,
                            start,
                            end: start + k + 16,
                        });
                    }
                    continue;
                }
                let tail_start = start + p.len();
                let pred = |c: u8| match charset {
                    0 => c.is_ascii_alphanumeric(),
                    1 => c.is_ascii_alphanumeric() || c == b'_' || c == b'-',
                    _ => c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'),
                };
                let tail = run_len(text, tail_start, pred);
                if tail >= *min_tail {
                    // AWS keys are exactly 20 chars; trim overlong runs
                    let end = if *rule == "aws-access-key" {
                        tail_start + 16
                    } else {
                        tail_start + tail
                    };
                    let secret = &text[start..end];
                    if !is_placeholder(&String::from_utf8_lossy(secret)) {
                        hits.push(Hit { rule, start, end });
                    }
                }
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn jwt_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"eyJ") {
        let start = from + pos;
        from = start + 3;
        if !boundary_before(bytes, start) {
            continue;
        }
        // three base64url segments separated by '.'
        let seg = |s: usize| {
            run_len(bytes, s, |c| {
                c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
            })
        };
        let l1 = seg(start);
        if l1 < 10 || bytes.get(start + l1) != Some(&b'.') {
            continue;
        }
        let s2 = start + l1 + 1;
        if !bytes[s2..].starts_with(b"eyJ") {
            continue;
        }
        let l2 = seg(s2);
        if l2 < 10 || bytes.get(s2 + l2) != Some(&b'.') {
            continue;
        }
        let s3 = s2 + l2 + 1;
        let l3 = seg(s3);
        if l3 >= 10 {
            hits.push(Hit {
                rule: "jwt",
                start,
                end: s3 + l3,
            });
        }
    }
}

fn telegram_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // <8-10 digits>:AA<32 token chars>
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && boundary_before(bytes, i) {
            let digits = run_len(bytes, i, |c| c.is_ascii_digit());
            let colon = i + digits;
            if (8..=10).contains(&digits)
                && bytes.get(colon) == Some(&b':')
                && bytes[colon + 1..].starts_with(b"AA")
            {
                let tail = run_len(&bytes[colon + 1..], 0, |c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
                });
                if tail >= 34 {
                    hits.push(Hit {
                        rule: "telegram-bot-token",
                        start: i,
                        end: colon + 1 + tail,
                    });
                    i = colon + 1 + tail;
                    continue;
                }
            }
            i += digits.max(1);
        } else {
            i += 1;
        }
    }
}

fn discord_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // webhook URL
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"discord.com/api/webhooks/") {
        let start = from + pos;
        from = start + 1;
        let rest = start + "discord.com/api/webhooks/".len();
        let tail = run_len(bytes, rest, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'/')
        });
        if tail >= 30 {
            hits.push(Hit {
                rule: "discord-webhook",
                start,
                end: rest + tail,
            });
        }
    }
    // bot token: [MN][\w-]{23,}\.[\w-]{6}\.[\w-]{27,}
    let mut i = 0;
    while i + 50 < bytes.len() {
        if matches!(bytes[i], b'M' | b'N') && boundary_before(bytes, i) {
            let tok = |s: usize| {
                run_len(bytes, s, |c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
                })
            };
            let l1 = tok(i);
            if l1 >= 24 && bytes.get(i + l1) == Some(&b'.') {
                let l2 = tok(i + l1 + 1);
                if l2 == 6 && bytes.get(i + l1 + 1 + l2) == Some(&b'.') {
                    let l3 = tok(i + l1 + 1 + l2 + 1);
                    if l3 >= 27 {
                        hits.push(Hit {
                            rule: "discord-bot-token",
                            start: i,
                            end: i + l1 + 1 + l2 + 1 + l3,
                        });
                        i += l1 + 1 + l2 + 1 + l3;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn connection_string_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let schemes: &[&str] = &[
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "mssql://",
        "sqlserver://",
    ];
    for scheme in schemes {
        let mut from = 0;
        while let Some(pos) = find_subslice(&bytes[from..], scheme.as_bytes()) {
            let start = from + pos;
            from = start + scheme.len();
            let rest = start + scheme.len();
            // user:password@
            let chunk_end = rest
                + run_len(bytes, rest, |c| {
                    !c.is_ascii_whitespace() && c != b'"' && c != b'\''
                });
            let chunk = &bytes[rest..chunk_end];
            if let (Some(colon), Some(at)) = (
                chunk.iter().position(|&c| c == b':'),
                chunk.iter().position(|&c| c == b'@'),
            ) {
                if colon < at && at - colon > 1 {
                    let pass = String::from_utf8_lossy(&chunk[colon + 1..at]).into_owned();
                    if !is_placeholder(&pass) {
                        hits.push(Hit {
                            rule: "database-connection-string",
                            start,
                            end: chunk_end,
                        });
                    }
                }
            }
        }
    }
    // Azure storage connection string AccountKey=<base64 80+>
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"AccountKey=") {
        let start = from + pos;
        from = start + 1;
        let rest = start + "AccountKey=".len();
        let tail = run_len(bytes, rest, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
        });
        if tail >= 80 {
            hits.push(Hit {
                rule: "azure-storage-key",
                start,
                end: rest + tail,
            });
        }
    }
}

const ASSIGN_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "private_key",
    "client_secret",
    "aws_secret_access_key",
];

fn assignment_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let lower: Vec<u8> = bytes.iter().map(|c| c.to_ascii_lowercase()).collect();
    for key in ASSIGN_KEYS {
        let mut from = 0;
        while let Some(pos) = find_subslice(&lower[from..], key.as_bytes()) {
            let kstart = from + pos;
            from = kstart + key.len();
            // skip spaces, require = or :, skip spaces and quote
            let mut i = kstart + key.len();
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'"' | b'\'') {
                i += 1;
            }
            if i >= bytes.len() || !matches!(bytes[i], b'=' | b':') {
                continue;
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let quote = if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let q = bytes[i];
                i += 1;
                Some(q)
            } else {
                None
            };
            let vstart = i;
            let vend = match quote {
                Some(q) => {
                    let mut j = vstart;
                    while j < bytes.len() && bytes[j] != q && bytes[j] != b'\n' {
                        j += 1;
                    }
                    j
                }
                None => {
                    vstart
                        + run_len(bytes, vstart, |c| {
                            !c.is_ascii_whitespace() && c != b',' && c != b';'
                        })
                }
            };
            if vend - vstart >= 8 {
                let value = String::from_utf8_lossy(&bytes[vstart..vend]).into_owned();
                if !is_placeholder(&value) && !value.starts_with("http") {
                    hits.push(Hit {
                        rule: "generic-credential-assignment",
                        start: vstart,
                        end: vend,
                    });
                }
            }
        }
    }
}

fn entropy_hits(bytes: &[u8], threshold: f64, existing: &[Hit], hits: &mut Vec<Hit>) {
    let mut i = 0;
    while i < bytes.len() {
        if is_token_char(bytes[i]) {
            let len = run_len(bytes, i, is_token_char);
            let tok = &bytes[i..i + len];
            if (20..=512).contains(&len) {
                let s = String::from_utf8_lossy(tok).into_owned();
                let mixed = tok.iter().any(|c| c.is_ascii_lowercase())
                    && tok.iter().any(|c| c.is_ascii_uppercase())
                    && tok.iter().any(|c| c.is_ascii_digit());
                let overlaps = existing.iter().any(|h| i < h.end && i + len > h.start);
                if mixed
                    && !overlaps
                    && !looks_like_hash_or_uuid(&s)
                    && !is_placeholder(&s)
                    && !s.contains("://")
                    && shannon_entropy(tok) >= threshold
                {
                    hits.push(Hit {
                        rule: "high-entropy-string",
                        start: i,
                        end: i + len,
                    });
                }
            }
            i += len.max(1);
        } else {
            i += 1;
        }
    }
}

fn scan_content(content: &[u8], entropy: f64) -> Vec<Hit> {
    let mut hits = Vec::new();
    prefix_hits(content, &mut hits);
    jwt_hits(content, &mut hits);
    telegram_hits(content, &mut hits);
    discord_hits(content, &mut hits);
    connection_string_hits(content, &mut hits);
    assignment_hits(content, &mut hits);
    // de-duplicate overlaps: keep the longest / most specific (earliest rule wins on tie)
    hits.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut dedup: Vec<Hit> = Vec::new();
    for h in hits {
        if dedup
            .iter()
            .any(|d: &Hit| h.start < d.end && h.end > d.start)
        {
            continue;
        }
        dedup.push(h);
    }
    let mut extra = Vec::new();
    entropy_hits(content, entropy, &dedup, &mut extra);
    dedup.extend(extra);
    dedup.sort_by_key(|h| h.start);
    dedup
}

// ---------- file walking ----------

fn load_allowlist(opts: &Options) -> Vec<String> {
    let path = opts.allowlist.clone().or_else(|| {
        let p = PathBuf::from(".secretscanignore");
        if p.exists() {
            Some(p)
        } else {
            None
        }
    });
    match path {
        Some(p) => fs::read_to_string(&p)
            .map(|s| {
                s.lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

fn load_gitignore(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(".gitignore"))
        .map(|s| {
            s.lines()
                .map(|l| {
                    l.trim()
                        .trim_start_matches('/')
                        .trim_end_matches('/')
                        .to_string()
                })
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
                .collect()
        })
        .unwrap_or_default()
}

fn glob_match(pattern: &str, name: &str) -> bool {
    // simple * wildcard match
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut pos = 0;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match name[pos..].find(part) {
            Some(off) => {
                if idx == 0 && off != 0 {
                    return false;
                }
                pos += off + part.len();
            }
            None => return false,
        }
    }
    pattern.ends_with('*')
        || name[pos..].is_empty()
        || parts.last().map(|p| name.ends_with(p)).unwrap_or(false)
}

fn collect_files(
    path: &Path,
    opts: &Options,
    gitignore: &[String],
    out: &mut Vec<PathBuf>,
    errors: &mut Vec<String>,
) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            errors.push(format!("{}: {e}", path.display()));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        return; // never follow symlinks: avoids loops and escaping the tree
    }
    if meta.is_dir() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if SKIP_DIRS.contains(&name.as_str()) {
            return;
        }
        let mut patterns = gitignore.to_vec();
        if !opts.no_gitignore {
            patterns.extend(load_gitignore(path));
        }
        match fs::read_dir(path) {
            Ok(entries) => {
                let mut paths: Vec<PathBuf> =
                    entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
                paths.sort();
                for p in paths {
                    let fname = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if !opts.no_gitignore
                        && patterns.iter().any(|pat| {
                            glob_match(pat, &fname) || glob_match(pat, &p.to_string_lossy())
                        })
                    {
                        continue;
                    }
                    collect_files(&p, opts, &patterns, out, errors);
                }
            }
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    } else if meta.is_file() {
        out.push(path.to_path_buf());
    }
}

fn line_col(content: &[u8], start: usize) -> (usize, usize) {
    let mut line = 1;
    let mut last_nl: Option<usize> = None;
    for (i, &b) in content.iter().enumerate().take(start) {
        if b == b'\n' {
            line += 1;
            last_nl = Some(i);
        }
    }
    let col = match last_nl {
        Some(nl) => {
            content[nl + 1..start]
                .iter()
                .filter(|&&b| (b & 0xC0) != 0x80)
                .count()
                + 1
        }
        None => {
            content[..start]
                .iter()
                .filter(|&&b| (b & 0xC0) != 0x80)
                .count()
                + 1
        }
    };
    (line, col)
}

fn scan_bytes(label: &str, content: &[u8], opts: &Options, allowlist: &[String]) -> Vec<Finding> {
    scan_content(content, opts.entropy)
        .into_iter()
        .filter(|h| {
            let secret = String::from_utf8_lossy(&content[h.start..h.end]).into_owned();
            !allowlist
                .iter()
                .any(|a| secret.contains(a.as_str()) || label.contains(a.as_str()))
        })
        .map(|h| {
            let (line, column) = line_col(content, h.start);
            Finding {
                path: label.to_string(),
                line,
                column,
                rule: h.rule,
                masked: mask(&String::from_utf8_lossy(&content[h.start..h.end])),
                start: h.start,
                end: h.end,
            }
        })
        .collect()
}

fn redact_file(path: &Path, content: &[u8], findings: &[Finding]) -> io::Result<()> {
    let mut ranges: Vec<(usize, usize)> = findings.iter().map(|f| (f.start, f.end)).collect();
    ranges.sort();
    let mut out: Vec<u8> = Vec::with_capacity(content.len());
    let mut pos = 0;
    for (s, e) in ranges {
        if s < pos {
            continue;
        }
        out.extend_from_slice(&content[pos..s]);
        out.extend_from_slice(b"***REDACTED***");
        pos = e;
    }
    out.extend_from_slice(&content[pos..]);
    let backup = path.with_extension(
        path.extension()
            .map(|e| format!("{}.bak", e.to_string_lossy()))
            .unwrap_or_else(|| "bak".into()),
    );
    fs::write(&backup, content)?;
    fs::write(path, out)
}

// ---------- output ----------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_json(findings: &[Finding], files_scanned: usize) {
    println!("{{");
    println!("  \"tool\": \"secretscan\",");
    println!("  \"version\": \"{VERSION}\",");
    println!("  \"files_scanned\": {files_scanned},");
    println!("  \"findings\": [");
    for (i, f) in findings.iter().enumerate() {
        let comma = if i + 1 < findings.len() { "," } else { "" };
        println!(
            "    {{\"path\": \"{}\", \"line\": {}, \"column\": {}, \"rule\": \"{}\", \"masked\": \"{}\"}}{}",
            json_escape(&f.path),
            f.line,
            f.column,
            f.rule,
            json_escape(&f.masked),
            comma
        );
    }
    println!("  ]");
    println!("}}");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", usage(Style::stdout()));
        return ExitCode::from(0);
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("secretscan {VERSION}");
        return ExitCode::from(0);
    }
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "{} {e}\n\n{}",
                Style::stderr().coral("✗ error:"),
                usage(Style::stderr())
            );
            return ExitCode::from(2);
        }
    };
    let allowlist = load_allowlist(&opts);
    let mut findings: Vec<Finding> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut files_scanned = 0usize;

    for p in &opts.paths {
        if p == "-" {
            let mut buf = Vec::new();
            match io::stdin().read_to_end(&mut buf) {
                Ok(_) => {
                    files_scanned += 1;
                    findings.extend(scan_bytes("<stdin>", &buf, &opts, &allowlist));
                }
                Err(e) => errors.push(format!("<stdin>: {e}")),
            }
            continue;
        }
        let path = Path::new(p);
        if !path.exists() {
            errors.push(format!("{p}: no such file or directory"));
            continue;
        }
        let mut files = Vec::new();
        if path.is_file() {
            files.push(path.to_path_buf());
        } else {
            collect_files(path, &opts, &[], &mut files, &mut errors);
        }
        for file in files {
            let ext = file
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if let Some(exts) = &opts.exts {
                if !exts.contains(&ext) {
                    continue;
                }
            } else if !opts.include_binary && BINARY_EXTS.contains(&ext.as_str()) {
                continue;
            }
            let meta = match fs::metadata(&file) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(format!("{}: {e}", file.display()));
                    continue;
                }
            };
            if meta.len() > opts.max_size {
                continue;
            }
            let content = match fs::read(&file) {
                Ok(c) => c,
                Err(e) => {
                    errors.push(format!("{}: {e}", file.display()));
                    continue;
                }
            };
            if !opts.include_binary && content[..content.len().min(8192)].contains(&0) {
                continue;
            }
            files_scanned += 1;
            let label = file.to_string_lossy().into_owned();
            let found = scan_bytes(&label, &content, &opts, &allowlist);
            if opts.redact && !found.is_empty() {
                if let Err(e) = redact_file(&file, &content, &found) {
                    errors.push(format!("{}: redact failed: {e}", file.display()));
                }
            }
            findings.extend(found);
        }
    }

    if opts.json {
        print_json(&findings, files_scanned);
    } else {
        let style = Style::stdout();
        println!(
            "{} {} {} {}",
            style.coral("◆"),
            style.bold("SecretScan"),
            style.muted(VERSION),
            style.muted("· local secret scanner (secrets always masked)")
        );
        println!("{}", style.muted(&"─".repeat(58)));
        for f in &findings {
            // Finding lines keep the stable "path:line:column: [rule] masked"
            // shape; colour (terminal only) never changes the text itself.
            println!(
                "{}:{}:{}: [{}] {}",
                style.mint(&f.path),
                f.line,
                f.column,
                style.amber(f.rule),
                style.muted(&f.masked)
            );
        }
        if !findings.is_empty() {
            println!("{}", style.muted(&"─".repeat(58)));
        }
        if findings.is_empty() {
            println!(
                "{} No secrets found ({files_scanned} file(s) scanned).",
                style.mint("✓")
            );
        } else {
            println!(
                "{} {} finding(s) in {} file(s) scanned. Secrets are masked; rotate anything real.",
                style.coral("⚠"),
                findings.len(),
                files_scanned
            );
        }
    }
    for e in &errors {
        eprintln!("{} {e}", Style::stderr().coral("✗ error:"));
    }
    if !errors.is_empty() && findings.is_empty() {
        ExitCode::from(2)
    } else if findings.is_empty() {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(content: &str) -> Vec<&'static str> {
        scan_content(content.as_bytes(), DEFAULT_ENTROPY)
            .iter()
            .map(|h| h.rule)
            .collect()
    }

    #[test]
    fn detects_each_pattern() {
        let cases: &[(&str, &str)] = &[
            ("aws-access-key", "key = AKIAIOSFODNN7REALKEY"),
            // Split literals: assembled at compile time so this fixture
            // does not trip GitHub secret scanning on the source itself.
            ("gcp-api-key", concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuv")),
            ("github-token", "ghp_1234567890abcdefghij1234567890abcdef"),
            ("gitlab-token", "glpat-1234567890abcdefghij"),
            ("slack-token", "xoxb-123456789012-abcdefghijkl"),
            ("stripe-secret-key", "sk_live_1234567890abcdefghij"),
            (
                "telegram-bot-token",
                concat!("123456789:", "AAE1234567890abcdefghijklmnopqrstuv"),
            ),
            ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"),
            ("private-key-block", "-----BEGIN RSA PRIVATE KEY-----"),
            ("database-connection-string", "postgres://app:s3cr3tpass@db.internal:5432/prod"),
            ("generic-credential-assignment", "password = \"correct-horse-battery\""),
        ];
        for (rule, sample) in cases {
            assert!(
                rules(sample).contains(rule),
                "missing {rule} in {sample:?}: {:?}",
                rules(sample)
            );
        }
    }

    #[test]
    fn near_miss_negatives() {
        for sample in [
            "id = 550e8400-e29b-41d4-a716-446655440000",
            "sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "password = \"your_password_here\"",
            "api_key = process.env.API_KEY",
            "the quick brown fox jumps over the lazy dog repeatedly",
            "AKIA short",
            "ghp_tooshort",
        ] {
            assert!(
                rules(sample).is_empty(),
                "false positive on {sample:?}: {:?}",
                rules(sample)
            );
        }
    }

    #[test]
    fn masking_never_reveals() {
        let m = mask("ghp_1234567890abcdefghij1234567890abcdef");
        assert!(!m.contains("1234567890abcdefghij"));
        assert_eq!(mask("short"), "********");
    }

    #[test]
    fn entropy_and_hash_exclusion() {
        assert!(shannon_entropy(b"aaaaaaaaaaaaaaaa") < 1.0);
        assert!(looks_like_hash_or_uuid(
            "550e8400-e29b-41d4-a716-446655440000"
        ));
        assert!(!looks_like_hash_or_uuid("Ab3dEf6hIjKlMnOpQrStUv"));
    }

    #[test]
    fn persian_text_no_panic_and_column() {
        let content = "سلام دنیا\nکلید: AKIAIOSFODNN7REALKEY\n";
        let hits = scan_content(content.as_bytes(), DEFAULT_ENTROPY);
        assert_eq!(hits.len(), 1);
        let (line, _col) = line_col(content.as_bytes(), hits[0].start);
        assert_eq!(line, 2);
    }

    #[test]
    fn style_plain_when_colour_off() {
        let plain = Style { color: false };
        assert_eq!(plain.amber("x"), "x");
        assert!(!usage(plain).contains('\x1b'));
        let coloured = Style { color: true };
        assert!(coloured.amber("x").contains("\x1b["));
        assert!(usage(coloured).contains("\x1b["));
    }

    #[test]
    fn usage_keeps_cli_contract() {
        let help = usage(Style { color: false });
        for flag in [
            "--json",
            "--redact",
            "--entropy",
            "--max-size",
            "--ext",
            "--allowlist",
            "--include-binary",
            "--no-gitignore",
            "-h, --help",
            "-V, --version",
            "NO_COLOR",
        ] {
            assert!(help.contains(flag), "help missing {flag}");
        }
    }

    #[test]
    fn glob_simple() {
        assert!(glob_match("*.log", "a.log"));
        assert!(!glob_match("*.log", "a.txt"));
        assert!(glob_match("build", "build"));
    }
}
