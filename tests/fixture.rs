use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
#[test]
fn cli_agrees_with_multilingual_fixture() {
    let f: Value = serde_json::from_str(include_str!("../interop/restart.json")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_svs-v3-lab"))
        .arg(f["now"].to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for key in ["local", "remote"] {
        writeln!(stdin, "{}", f["wire"][key].as_str().unwrap()).unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let actual: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(actual["merged"], f["wire"]["merged"]);
    assert_eq!(actual["missing"], f["missing"]);
}
