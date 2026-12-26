
<div align="center">

# ◆ SecretScan

<p><strong>Fast local secret scanner in Rust — find leaked keys and tokens before they reach a commit.</strong></p>

<p><code>Rust · standard library only</code> <code>Single binary</code> <code>Masked output</code> <code>JSON · CI-ready exit codes</code> <code>MIT</code></p>

<p>⬇️ <a href="https://github.com/CWRK43/secretscan/releases"><strong>Downloads</strong></a> · <a href="https://cwrk43.github.io/">All tools &amp; guides</a> · <a href="README.fa.md">فارسی</a></p>

</div>

---


**Fast local secret scanner in Rust.** Finds leaked API keys, tokens and
credentials in files, folders and stdin — before they reach a commit.
Single binary, standard library only, no network, and the secret itself is
**never printed**: every finding is masked.

## Install

Download a binary from [Releases](https://github.com/CWRK43/secretscan/releases),
or build from source:

```sh
cargo build --release
./target/release/secretscan --help
```

## Usage

```sh
secretscan .                  # scan current directory recursively
secretscan src/ config.env    # specific paths
cat file.txt | secretscan -   # stdin
secretscan --json .           # machine-readable output for CI
secretscan --redact .         # replace secrets in place (keeps .bak backups)
secretscan --entropy 5.0 .    # stricter high-entropy threshold
secretscan --ext rs,py,env .  # only these extensions
```

Exit codes are CI-ready: `0` clean, `1` findings, `2` usage/IO error.
Human output is coloured only on a terminal; set `NO_COLOR` (any value) to
turn colour off. Piped output and `--json` are always plain.

## What it detects

- AWS access keys, GCP API keys, Azure storage keys
- GitHub (classic + fine-grained), GitLab, Slack, Discord (bot + webhook),
  Telegram bot tokens, npm and PyPI tokens
- Stripe, OpenAI and Anthropic secret keys, SendGrid keys
- Private key blocks (`-----BEGIN … PRIVATE KEY-----`)
- JWTs, database connection strings with passwords
- Generic credential assignments (`password = "…"`, `api_key: …`)
- High-entropy strings (Shannon entropy, threshold configurable)

Near-miss negatives are excluded on purpose: UUIDs, plain hex hashes
(md5/sha1/sha256…), documentation placeholders (`your_password_here`,
`process.env.…`) and short tokens do not fire.

## Safety properties

- **Masked output** — findings show only the first 4 and last 2 characters
  plus length; the full secret never reaches stdout, JSON or logs.
- **Local only** — no network calls, no telemetry.
- **Symlinks are never followed**, binary files and files over the size cap
  (default 10 MB) are skipped, and simple `.gitignore` patterns are honoured.
- **Allowlist** — put one allowed substring per line in `.secretscanignore`
  (or pass `--allowlist FILE`) for known-safe fixtures.
- **`--redact`** writes a `.bak` backup next to every changed file first.

## Limitations (honest)

- Pattern + entropy detection cannot catch every secret format; a clean scan
  is not proof that nothing leaked. Rotate anything real that was exposed.
- `.gitignore` support is intentionally simple (name and `*` patterns, no
  negation or `**` semantics).
- High-entropy detection needs mixed case + digits, so all-lowercase random
  strings below the pattern rules can slip through; lower `--entropy` if you
  want more sensitivity at the cost of more noise.
- Test fixtures in this repository contain fake secrets on purpose, so
  scanning this repo itself reports findings — that is expected.

## License

MIT
