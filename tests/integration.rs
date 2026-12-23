use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_secretscan")
}

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("secretscan-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn clean_file_exit_0() {
    let dir = tmpdir("clean");
    fs::write(dir.join("a.txt"), "hello world, nothing here\n").unwrap();
    let (code, out) = run(&[dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn secret_file_exit_1_and_masked() {
    let dir = tmpdir("secret");
    let secret = "ghp_1234567890abcdefghij1234567890abcdef";
    fs::write(dir.join("a.txt"), format!("token {secret}\n")).unwrap();
    let (code, out) = run(&[dir.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains("github-token"), "{out}");
    assert!(!out.contains(secret), "secret leaked in output: {out}");
}

#[test]
fn json_output() {
    let dir = tmpdir("json");
    fs::write(dir.join("a.env"), "AWS_KEY=AKIAIOSFODNN7REALKEY\n").unwrap();
    let (code, out) = run(&["--json", dir.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains("\"rule\": \"aws-access-key\""), "{out}");
    assert!(!out.contains("AKIAIOSFODNN7REALKEY"), "{out}");
}

#[test]
fn stdin_scan() {
    let mut child = Command::new(bin())
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"password = \"correct-horse-battery\"\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn missing_path_exit_2() {
    let (code, _) = run(&["/nonexistent/secretscan/nope"]);
    assert_eq!(code, 2);
}

#[test]
fn redact_with_backup() {
    let dir = tmpdir("redact");
    let file = dir.join("config.txt");
    fs::write(&file, "key AKIAIOSFODNN7REALKEY end\n").unwrap();
    let (code, _) = run(&["--redact", file.to_str().unwrap()]);
    assert_eq!(code, 1);
    let after = fs::read_to_string(&file).unwrap();
    assert!(after.contains("***REDACTED***"), "{after}");
    assert!(!after.contains("AKIAIOSFODNN7REALKEY"));
    assert!(dir.join("config.txt.bak").exists());
}

#[test]
fn binary_and_gitignore_skipped() {
    let dir = tmpdir("skip");
    fs::write(dir.join("blob.bin"), b"\x00\x01AKIAIOSFODNN7REALKEY").unwrap();
    fs::write(dir.join(".gitignore"), "ignored.txt\n").unwrap();
    fs::write(dir.join("ignored.txt"), "AKIAIOSFODNN7REALKEY\n").unwrap();
    fs::write(dir.join("ok.txt"), "clean\n").unwrap();
    let (code, out) = run(&[dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn allowlist_suppresses() {
    let dir = tmpdir("allow");
    fs::write(dir.join("a.txt"), "AKIAIOSFODNN7REALKEY\n").unwrap();
    let allow = dir.join("allow.txt");
    fs::write(&allow, "AKIAIOSFODNN7REALKEY\n").unwrap();
    let (code, out) = run(&[
        "--allowlist",
        allow.to_str().unwrap(),
        dir.join("a.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn large_and_unicode_files() {
    let dir = tmpdir("large");
    let mut content = "سلام دنیا، این یک متن فارسی است.\n".repeat(5000);
    content.push_str("token ghp_1234567890abcdefghij1234567890abcdef\n");
    fs::write(dir.join("big.txt"), content).unwrap();
    let (code, out) = run(&[dir.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains("github-token"), "{out}");
}
