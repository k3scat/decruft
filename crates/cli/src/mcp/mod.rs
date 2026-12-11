//! `decruft mcp`: a Model Context Protocol server on stdin and stdout, one JSON-RPC message per
//! line, for AI agents. Nothing but protocol messages is written to stdout; logs go to stderr.
//!
//! It serves both eras of the protocol, as revision 2026-07-28 allows: a request that names its
//! version in `_meta` is served on its own, and a client that starts with `initialize` gets the
//! handshake of revisions 2025-11-25 and earlier. Results have the same shape either way.

mod tools;

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use serde_json::{Map, Value, json};

/// Newest first. The first is stateless; `initialize` negotiates one of the others.
const VERSIONS: [&str; 5] = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";
/// The tool list changes only with the command line, that is with another process.
const LIST_TTL_MS: u64 = 3_600_000;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// Serves until stdin ends.
pub fn serve(allow_changes: bool) -> ExitCode {
    let mode = if allow_changes {
        "changes allowed"
    } else {
        "read-only"
    };
    eprintln!("decruft mcp: serving on stdio, {mode}");
    match run(io::stdin().lock(), &mut io::stdout().lock(), allow_changes) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("decruft mcp: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Answers the messages of `input`, one per line, one request at a time, until it ends.
fn run(mut input: impl BufRead, output: &mut impl Write, allow_changes: bool) -> io::Result<()> {
    let mut server = Server {
        allow_changes,
        initialized: false,
    };
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if let Some(reply) = server.handle(&line) {
            // Compact JSON escapes every newline, so a message is always one line.
            serde_json::to_writer(&mut *output, &reply)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

struct Server {
    allow_changes: bool,
    /// A client sent `initialize`, so its requests need not name their version.
    initialized: bool,
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }
}

impl Server {
    /// The reply to one line, if it needs one.
    fn handle(&mut self, line: &[u8]) -> Option<Value> {
        if line.trim_ascii().is_empty() {
            return None;
        }
        let message: Value = match serde_json::from_slice(line) {
            Ok(message) => message,
            Err(error) => {
                let error = RpcError::new(PARSE_ERROR, format!("Parse error: {error}"));
                return Some(failure(&Value::Null, error));
            }
        };
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id");
        let request_id = id.filter(|id| id.is_string() || id.is_number());
        match (method, id, request_id) {
            // Notifications are never answered: `initialized` and `cancelled` need nothing from
            // a server that answers one request at a time, and others are ignored.
            (Some(_), None, _) => None,
            (Some(method), _, Some(id)) if message["jsonrpc"] == "2.0" => {
                let params = message.get("params").and_then(Value::as_object);
                let params = params.cloned().unwrap_or_default();
                Some(match self.request(method, &params) {
                    Ok(result) => success(id, result),
                    Err(error) => failure(id, error),
                })
            }
            // A response: this server sends no requests, so there is nothing to match it with.
            (None, Some(_), _)
                if message.get("result").is_some() || message.get("error").is_some() =>
            {
                None
            }
            _ => Some(failure(
                request_id.unwrap_or(&Value::Null),
                RpcError::new(
                    INVALID_REQUEST,
                    "Invalid Request: not a JSON-RPC 2.0 request",
                ),
            )),
        }
    }

    fn request(&mut self, method: &str, params: &Map<String, Value>) -> Result<Value, RpcError> {
        match method {
            "initialize" => Ok(self.initialize(params)),
            "ping" => Ok(json!({})),
            "server/discover" => self.check_version(params).map(|()| {
                json!({
                    "supportedVersions": VERSIONS,
                    "capabilities": { "tools": {} },
                    "instructions": tools::INSTRUCTIONS,
                    "ttlMs": LIST_TTL_MS,
                    "cacheScope": "private",
                })
            }),
            "tools/list" => self.check_version(params).map(|()| {
                json!({
                    "tools": tools::list(self.allow_changes),
                    "ttlMs": LIST_TTL_MS,
                    "cacheScope": "private",
                })
            }),
            "tools/call" => {
                self.check_version(params)?;
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Err(RpcError::new(INVALID_PARAMS, "tools/call needs a `name`"));
                };
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(arguments)) => arguments.clone(),
                    Some(_) => {
                        return Err(RpcError::new(
                            INVALID_PARAMS,
                            "`arguments` is not an object",
                        ));
                    }
                };
                tools::call(name, &arguments, self.allow_changes)
                    .ok_or_else(|| RpcError::new(INVALID_PARAMS, format!("Unknown tool: {name}")))
            }
            _ => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    /// The legacy handshake: answers with the requested version if it is one `initialize`
    /// negotiates, else with the newest of those.
    fn initialize(&mut self, params: &Map<String, Value>) -> Value {
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let legacy = &VERSIONS[1..];
        let version = (legacy.iter())
            .find(|&&version| Some(version) == requested)
            .unwrap_or(&legacy[0]);
        let client = &params.get("clientInfo").unwrap_or(&Value::Null)["name"];
        eprintln!("decruft mcp: initialized by {client} with protocol {version}");
        self.initialized = true;
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": {} },
            "serverInfo": server_info(),
            "instructions": tools::INSTRUCTIONS,
        })
    }

    /// Accepts a request that names a supported version and the client's capabilities in its
    /// `_meta`, or any request once `initialize` negotiated a version.
    fn check_version(&self, params: &Map<String, Value>) -> Result<(), RpcError> {
        let meta = params.get("_meta").unwrap_or(&Value::Null);
        match meta.get(VERSION_KEY) {
            None if self.initialized => Ok(()),
            None => Err(RpcError::new(
                INVALID_PARAMS,
                format!("`_meta` has no `{VERSION_KEY}`, and no `initialize` came first"),
            )),
            Some(version) if !version.as_str().is_some_and(|v| VERSIONS.contains(&v)) => {
                let requested = version.as_str().map_or(version.to_string(), str::to_owned);
                Err(RpcError {
                    code: UNSUPPORTED_VERSION,
                    message: "Unsupported protocol version".into(),
                    data: Some(json!({ "supported": VERSIONS, "requested": requested })),
                })
            }
            Some(_) if !meta[CAPABILITIES_KEY].is_object() => Err(RpcError::new(
                INVALID_PARAMS,
                format!("`_meta` has no `{CAPABILITIES_KEY}`"),
            )),
            Some(_) => Ok(()),
        }
    }
}

fn server_info() -> Value {
    json!({ "name": "decruft", "title": "Decruft", "version": env!("CARGO_PKG_VERSION") })
}

fn success(id: &Value, mut result: Value) -> Value {
    result["resultType"] = "complete".into();
    result["_meta"] = json!({ SERVER_INFO_KEY: server_info() });
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn failure(id: &Value, error: RpcError) -> Value {
    let message = tools::clean(&error.message, tools::MAX_TEXT);
    let mut body = json!({ "code": error.code, "message": message });
    if let Some(data) = error.data {
        body["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": body })
}

#[cfg(test)]
mod tests;
