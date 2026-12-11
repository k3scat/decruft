//! A real `decruft mcp` session over stdio, with read-only calls only.
#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

#[test]
fn a_session_over_stdio_carries_only_json_rpc_on_stdout() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_decruft"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let call = |name: &str, arguments: Value| json!({ "name": name, "arguments": arguments });
    let messages = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "decruft-test", "version": "0" },
        }}),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": call("modules", json!({})) }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": call("scan", json!({ "module": "leftovers", "limit": 2 })) }),
    ];
    let mut stdin = server.stdin.take().unwrap();
    for message in &messages {
        writeln!(stdin, "{message}").unwrap();
    }
    drop(stdin);
    let output = server.wait_with_output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    let replies: Vec<Value> = (stdout.lines())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let ids: Vec<_> = replies.iter().map(|reply| reply["id"].clone()).collect();
    assert_eq!(ids, [1, 2, 3, 4]);
    for reply in &replies {
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(reply.get("result").is_some(), "{reply}");
    }
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    let tools = replies[1]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "scan"));
    assert!(!tools.iter().any(|tool| tool["name"] == "apply"));
    assert_eq!(
        replies[2]["result"]["structuredContent"]["modules"]
            .as_array()
            .unwrap()
            .len(),
        decruft_core::Module::ALL.len()
    );
    let scan = &replies[3]["result"];
    assert_eq!(scan["isError"], false, "{scan}");
    let rows = scan["structuredContent"]["rows"].as_array().unwrap();
    let total = scan["structuredContent"]["summary"]["total"]
        .as_u64()
        .unwrap();
    assert_eq!(rows.len() as u64, total.min(2), "{scan}");
}
