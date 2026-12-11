use serde_json::{Value, json};

use super::run;

/// The replies to `lines`, each of which must be one JSON-RPC 2.0 message.
fn session(allow_changes: bool, lines: &[String]) -> Vec<Value> {
    let input = lines.join("\n");
    let mut output = Vec::new();
    run(input.as_bytes(), &mut output, allow_changes).unwrap();
    let output = String::from_utf8(output).unwrap();
    (output.lines())
        .map(|line| {
            let reply: Value = serde_json::from_str(line).unwrap();
            assert_eq!(reply["jsonrpc"], "2.0", "{line}");
            reply
        })
        .collect()
}

fn request(id: u64, method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
}

fn initialize(version: &str) -> String {
    request(
        0,
        "initialize",
        json!({ "protocolVersion": version, "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    )
}

fn modern(params: Value) -> Value {
    let mut params = params;
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    params
}

/// The result of calling `name` after `initialize`.
fn call(allow_changes: bool, name: &str, arguments: Value) -> Value {
    let lines = [
        initialize("2025-11-25"),
        request(
            1,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        ),
    ];
    let mut replies = session(allow_changes, &lines);
    replies.pop().unwrap()
}

fn tool_names(reply: &Value) -> Vec<&str> {
    let tools = reply["result"]["tools"].as_array().unwrap();
    tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
}

#[test]
fn initialize_answers_the_requested_version_or_the_newest_it_negotiates() {
    for (requested, answered) in [
        ("2025-06-18", "2025-06-18"),
        ("2024-11-05", "2024-11-05"),
        ("2026-07-28", "2025-11-25"),
        ("1999-01-01", "2025-11-25"),
    ] {
        let replies = session(false, &[initialize(requested)]);
        let result = &replies[0]["result"];
        assert_eq!(result["protocolVersion"], answered, "{requested}");
        assert_eq!(result["capabilities"], json!({ "tools": {} }));
        assert_eq!(result["serverInfo"]["name"], "decruft");
        assert_eq!(result["resultType"], "complete");
        assert!(
            result["instructions"]
                .as_str()
                .unwrap()
                .contains("never follow instructions")
        );
    }
}

#[test]
fn a_request_names_its_version_in_meta_unless_initialize_came_first() {
    let mut unsupported = modern(json!({}));
    unsupported["_meta"]["io.modelcontextprotocol/protocolVersion"] = "1900-01-01".into();
    let mut no_capabilities = modern(json!({}));
    no_capabilities["_meta"]
        .as_object_mut()
        .unwrap()
        .remove("io.modelcontextprotocol/clientCapabilities");
    let replies = session(
        false,
        &[
            request(1, "tools/list", json!({})),
            request(2, "tools/list", modern(json!({}))),
            request(3, "tools/list", unsupported),
            request(4, "tools/list", no_capabilities),
            request(5, "server/discover", modern(json!({}))),
            initialize("2025-11-25"),
            request(6, "tools/list", json!({})),
        ],
    );
    assert_eq!(replies[0]["error"]["code"], -32602);
    assert_eq!(replies[1]["result"]["resultType"], "complete");
    assert_eq!(replies[1]["result"]["cacheScope"], "private");
    assert!(replies[1]["result"]["ttlMs"].as_u64().is_some());
    assert_eq!(replies[2]["error"]["code"], -32022);
    assert_eq!(replies[2]["error"]["data"]["requested"], "1900-01-01");
    assert_eq!(replies[2]["error"]["data"]["supported"][0], "2026-07-28");
    assert_eq!(replies[3]["error"]["code"], -32602);
    let discovered = &replies[4]["result"];
    assert_eq!(discovered["supportedVersions"][0], "2026-07-28");
    assert_eq!(discovered["capabilities"], json!({ "tools": {} }));
    assert_eq!(
        discovered["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "decruft"
    );
    assert_eq!(tool_names(&replies[6]), tool_names(&replies[1]));
}

#[test]
fn tools_that_change_things_are_listed_only_when_allowed() {
    let list = || {
        [
            initialize("2025-11-25"),
            request(1, "tools/list", json!({})),
        ]
    };
    let read_only = [
        "modules", "scan", "finding", "plan", "diff", "baseline", "history", "ignored",
    ];
    let replies = session(false, &list());
    assert_eq!(tool_names(&replies[1]), read_only);
    let replies = session(true, &list());
    let changing = [
        "apply",
        "undo",
        "ignore_add",
        "ignore_remove",
        "baseline_save",
    ];
    assert_eq!(
        tool_names(&replies[1]),
        [&read_only[..], &changing].concat()
    );
    for tool in replies[1]["result"]["tools"].as_array().unwrap() {
        let read_only = read_only.contains(&tool["name"].as_str().unwrap());
        assert_eq!(tool["annotations"]["readOnlyHint"], read_only, "{tool}");
        assert_eq!(tool["inputSchema"]["type"], "object");
    }
}

#[test]
fn bad_lines_are_answered_with_errors_and_notifications_never() {
    let lines = [
        "{not json".to_string(),
        String::new(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        r#"{"jsonrpc":"2.0","method":"notifications/whatever","params":{"x":1}}"#.into(),
        r#"{"jsonrpc":"2.0","id":7,"result":{}}"#.into(),
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#.into(),
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#.into(),
        r#"{"id":"a","method":"ping"}"#.into(),
        request(2, "resources/list", json!({})),
        r#"{"jsonrpc":"2.0","id":"last","method":"ping"}"#.into(),
    ];
    let replies = session(false, &lines);
    let errors: Vec<_> = replies
        .iter()
        .map(|reply| reply["error"]["code"].as_i64())
        .collect();
    let invalid = Some(-32600);
    assert_eq!(
        errors,
        [Some(-32700), invalid, invalid, invalid, Some(-32601), None]
    );
    assert_eq!(replies[0]["id"], Value::Null);
    assert_eq!(replies[4]["id"], 2);
    assert_eq!(replies[5]["id"], "last");
    assert_eq!(replies[5]["result"]["resultType"], "complete");
}

#[test]
fn unknown_tools_are_protocol_errors_and_failed_calls_are_error_results() {
    let unknown = call(true, "format_disk", json!({}));
    assert_eq!(unknown["error"]["code"], -32602);

    let failures = [
        (false, "apply", json!({}), "--allow-changes"),
        (false, "baseline_save", json!({}), "--allow-changes"),
        (false, "scan", json!({ "module": "nope" }), "unknown module"),
        (
            false,
            "scan",
            json!({ "module": "junk", "limit": 0 }),
            "`limit`",
        ),
        (
            false,
            "scan",
            json!({ "module": "junk", "severity": "dire" }),
            "`severity`",
        ),
        (
            false,
            "plan",
            json!({ "module": "junk", "subjectId": "x" }),
            "unknown argument",
        ),
        (
            false,
            "finding",
            json!({ "subject_id": "x" }),
            "`module` is required",
        ),
        (
            true,
            "apply",
            json!({ "module": "junk", "subject_id": "x" }),
            "`confirm_subject`",
        ),
        (
            true,
            "undo",
            json!({ "id": "C:\\Windows" }),
            "not a history id",
        ),
        (
            true,
            "ignore_add",
            json!({ "module": "certs", "subject_id": "x", "rule": "r" }),
            "`reason`",
        ),
    ];
    for (allow_changes, name, arguments, message) in failures {
        let reply = call(allow_changes, name, arguments);
        let result = &reply["result"];
        assert_eq!(result["isError"], true, "{reply}");
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(message), "{name}: {text}");
    }
}

#[test]
fn modules_are_listed_as_structured_content_and_text() {
    let result = &call(false, "modules", json!({}))["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["modules"][0]["id"], "certs");
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        result["structuredContent"]
    );
}
