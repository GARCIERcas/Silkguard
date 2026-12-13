use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

const ORIGIN: &str = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/";

fn send(origin: &str, request: Value, size: Option<u32>) -> Option<String> {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let exe = dir.join(format!("silkguard-host{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_silkguard-scanner"), &exe).unwrap();
    let downloads = dir.join("Downloads");
    fs::create_dir(&downloads).unwrap();
    fs::write(downloads.join("sample.txt"), b"An ordinary text document.").unwrap();
    let config = json!({"directory":downloads,"origin":ORIGIN,"amsi":true});
    fs::write(dir.join("config.json"), config.to_string()).unwrap();
    let mut child = Command::new(exe)
        .arg(origin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut request = request;
    if request["path"] == "SAMPLE_PATH" {
        request["path"] = json!(downloads.join("sample.txt"));
    }
    let data = request.to_string();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(&size.unwrap_or(data.len() as u32).to_ne_bytes())
        .unwrap();
    input.write_all(data.as_bytes()).unwrap();
    drop(input);
    let response = child.wait_with_output().unwrap();
    assert!(response.status.success());
    let bytes = response.stdout;
    if bytes.is_empty() {
        return None;
    }
    assert_eq!(
        u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len() - 4
    );
    let result: Value = serde_json::from_slice(&bytes[4..]).unwrap();
    Some(result["status"].as_str().unwrap().to_string())
}

#[test]
fn rejects_bad_origin_length_operation_and_path() {
    let request = json!({"op":"scan","path":"relative"});
    assert_eq!(send("https://example.test/", request.clone(), None), None);
    assert_eq!(send(ORIGIN, request.clone(), Some(32769)), None);
    assert_eq!(send(ORIGIN, request, None).as_deref(), Some("rejected"));
    assert_eq!(
        send(ORIGIN, json!({"op":"unknown"}), None).as_deref(),
        Some("rejected")
    );
}

#[test]
#[cfg(windows)]
#[ignore = "Requires an active Windows AMSI provider"]
fn amsi() {
    assert_eq!(
        send(ORIGIN, json!({"op":"status"}), None).as_deref(),
        Some("ready")
    );
    assert_eq!(
        send(ORIGIN, json!({"op":"scan","path":"SAMPLE_PATH"}), None).as_deref(),
        Some("clean")
    );
}
