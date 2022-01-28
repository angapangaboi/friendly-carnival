use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> std::path::PathBuf {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("target");
    p.push(if cfg!(debug_assertions) { "debug" } else { "release" });
    p.push("passvault");
    p
}

fn run(home: &std::path::Path, args: &[&str], stdin_text: &str) -> (String, String, i32) {
    let mut child = Command::new(bin())
        .args(args)
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_text.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

#[test]
fn smoke_round_trip() {
    let tmp = std::env::temp_dir().join(format!("passvault-it-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let _guard = scopeguard(&tmp);

    let pw = "hunter2hunter2\n";

    let (_o, _e, c) = run(&tmp, &["init"], &format!("{pw}{pw}"));
    assert_eq!(c, 0, "init exit");

    let stdin = format!("{pw}alice\ns3cret\nhttps://example.com\n");
    let (_o, _e, c) = run(&tmp, &["add", "demo"], &stdin);
    assert_eq!(c, 0, "add exit");

    let (out, _e, c) = run(&tmp, &["list"], pw);
    assert_eq!(c, 0, "list exit");
    assert!(out.contains("demo"), "list out: {out}");

    let (out, _e, c) = run(&tmp, &["get", "demo"], pw);
    assert_eq!(c, 0, "get exit");
    assert!(out.contains("alice"), "get out: {out}");
    assert!(out.contains("s3cret"), "get out: {out}");

    let (_o, _e, c) = run(&tmp, &["delete", "demo"], pw);
    assert_eq!(c, 0, "delete exit");
}

struct ScopeGuard<'a>(&'a std::path::Path);
impl Drop for ScopeGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0);
    }
}
fn scopeguard(p: &std::path::Path) -> ScopeGuard<'_> {
    ScopeGuard(p)
}
