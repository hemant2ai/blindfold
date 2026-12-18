//! Line-delimited JSON-RPC 2.0 MCP server for advisory policy checks.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::killswitch::KillSwitch;
use crate::policy::{ActionKind, PolicyConfig, PolicyDecision, PolicyEngine};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub struct McpServer {
    engine: PolicyEngine,
    policy_latch: KillSwitch,
    initialize_seen: bool,
    initialized: bool,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self {
            engine: PolicyEngine::new(PolicyConfig::default()),
            policy_latch: KillSwitch::new(800),
            initialize_seen: false,
            initialized: false,
        }
    }

    /// Process one JSON-RPC message. Notifications intentionally produce no response.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let value = match serde_json::from_str::<Value>(line) {
            Ok(value) => value,
            Err(error) => {
                return Some(
                    json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("Parse error: {error}") }
                    })
                    .to_string(),
                )
            }
        };
        self.handle_value(value)
            .map(|response| response.to_string())
    }

    fn handle_value(&mut self, value: Value) -> Option<Value> {
        let Some(object) = value.as_object() else {
            return Some(error_response(Value::Null, -32600, "Invalid Request"));
        };
        let id = object.get("id").cloned();
        let id_is_valid = id
            .as_ref()
            .map(|value| value.is_string() || value.is_number() || value.is_null())
            .unwrap_or(true);
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || object.get("method").and_then(Value::as_str).is_none()
            || !id_is_valid
            || object
                .keys()
                .any(|key| !["jsonrpc", "method", "params", "id"].contains(&key.as_str()))
        {
            return Some(error_response(
                if id_is_valid {
                    id.unwrap_or(Value::Null)
                } else {
                    Value::Null
                },
                -32600,
                "Invalid Request",
            ));
        }

        let method = object.get("method").and_then(Value::as_str).unwrap();
        let params = object.get("params");
        let response = match method {
            "initialize" => self.initialize(params),
            "notifications/initialized" => {
                if self.initialize_seen {
                    self.initialized = true;
                }
                Ok(json!({}))
            }
            "ping" => {
                if !self.initialized {
                    Err((-32002, "Server not initialized".to_string()))
                } else {
                    validate_empty_params(params).map(|()| json!({}))
                }
            }
            "tools/list" => {
                if !self.initialized {
                    Err((-32002, "Server not initialized".to_string()))
                } else {
                    list_tools(params)
                }
            }
            "tools/call" => {
                if !self.initialized {
                    Err((-32002, "Server not initialized".to_string()))
                } else {
                    self.call_tool(params)
                }
            }
            _ => Err((-32601, format!("Method not found: {method}"))),
        };

        id.map(|id| match response {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error_response(id, code, &message),
        })
    }

    fn initialize(&mut self, params: Option<&Value>) -> Result<Value, (i64, String)> {
        if self.initialize_seen {
            return Err((-32600, "initialize may only be called once".into()));
        }
        let params = params
            .and_then(Value::as_object)
            .ok_or_else(|| (-32602, "initialize params must be an object".into()))?;
        for required in ["protocolVersion", "capabilities", "clientInfo"] {
            if !params.contains_key(required) {
                return Err((-32602, format!("initialize params missing {required}")));
            }
        }
        if params.get("protocolVersion").and_then(Value::as_str) != Some(PROTOCOL_VERSION) {
            return Err((
                -32602,
                format!("Unsupported protocol version; expected {PROTOCOL_VERSION}"),
            ));
        }
        if !params.get("capabilities").is_some_and(Value::is_object)
            || !params.get("clientInfo").is_some_and(Value::is_object)
            || params.keys().any(|key| {
                !["protocolVersion", "capabilities", "clientInfo", "_meta"].contains(&key.as_str())
            })
        {
            return Err((-32602, "Invalid initialize params".into()));
        }
        self.initialize_seen = true;
        Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "blindfold", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Provides advisory policy checks only. It does not execute UI actions or verify MCP-supplied window labels. Its policy latch does not stop actions in another process."
        }))
    }

    fn call_tool(&mut self, params: Option<&Value>) -> Result<Value, (i64, String)> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CallParams {
            name: String,
            #[serde(default)]
            arguments: Value,
            #[serde(rename = "_meta")]
            _meta: Option<Value>,
        }

        let params = params
            .cloned()
            .ok_or_else(|| (-32602, "tools/call params are required".into()))?;
        let call: CallParams = serde_json::from_value(params)
            .map_err(|error| (-32602, format!("Invalid tools/call params: {error}")))?;
        match call.name.as_str() {
            "policy_check" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PolicyParams {
                    window_title: String,
                    action: ActionInput,
                }

                #[derive(Deserialize)]
                #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
                enum ActionInput {
                    Click { x: u32, y: u32 },
                    TypeText { text: String },
                    KeyCombo { keys: String },
                    Scroll { dy: i32 },
                }

                let input: PolicyParams =
                    serde_json::from_value(call.arguments).map_err(|error| {
                        (-32602, format!("Invalid policy_check arguments: {error}"))
                    })?;
                if self.policy_latch.is_tripped() {
                    return Ok(tool_result(
                        "POLICY_CHECK_BLOCKED: advisory policy latch is tripped; no UI action was executed",
                        true,
                    ));
                }
                let action = match input.action {
                    ActionInput::Click { x, y } => ActionKind::Click { x, y },
                    ActionInput::TypeText { text } => ActionKind::TypeText { text },
                    ActionInput::KeyCombo { keys } => ActionKind::KeyCombo { keys },
                    ActionInput::Scroll { dy } => ActionKind::Scroll { dy },
                };
                let (message, is_error) = match self
                    .engine
                    .evaluate_policy(&input.window_title, &action)
                {
                    PolicyDecision::Allow => (
                        "POLICY_ACCEPTED_UNVERIFIED_IDENTITY: advisory decision only; action was not executed".into(),
                        false,
                    ),
                    PolicyDecision::Deny(reason) => (format!("POLICY_DENIED: {reason}"), true),
                };
                Ok(tool_result(&message, is_error))
            }
            "trip_policy_latch" => {
                validate_empty_arguments(&call.arguments)?;
                self.policy_latch.trip();
                Ok(tool_result(
                    "Advisory policy latch tripped; this MCP server does not execute UI actions or stop actions in other processes",
                    false,
                ))
            }
            "policy_latch_status" => {
                validate_empty_arguments(&call.arguments)?;
                Ok(tool_result(
                    if self.policy_latch.is_tripped() {
                        "Advisory policy latch is tripped"
                    } else {
                        "Advisory policy latch is not tripped"
                    },
                    false,
                ))
            }
            name => Err((-32602, format!("Unsupported tool: {name}"))),
        }
    }
}

fn validate_empty_arguments(arguments: &Value) -> Result<(), (i64, String)> {
    if arguments.is_null() || arguments.as_object().is_some_and(Map::is_empty) {
        Ok(())
    } else {
        Err((-32602, "Tool does not accept arguments".into()))
    }
}

fn validate_empty_params(params: Option<&Value>) -> Result<(), (i64, String)> {
    match params {
        None => Ok(()),
        Some(Value::Object(object)) if object.is_empty() => Ok(()),
        _ => Err((-32602, "Method does not accept params".into())),
    }
}

fn list_tools(params: Option<&Value>) -> Result<Value, (i64, String)> {
    validate_empty_params(params)?;
    Ok(json!({
        "tools": [
            {
                "name": "policy_check",
                "description": "Evaluate a policy against a caller-supplied window label and action. The label is not independently verified; this tool does not execute actions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "window_title": { "type": "string" },
                        "action": {
                            "oneOf": [
                                { "type": "object", "properties": { "type": { "const": "click" }, "x": { "type": "integer", "minimum": 0 }, "y": { "type": "integer", "minimum": 0 } }, "required": ["type", "x", "y"], "additionalProperties": false },
                                { "type": "object", "properties": { "type": { "const": "type_text" }, "text": { "type": "string" } }, "required": ["type", "text"], "additionalProperties": false },
                                { "type": "object", "properties": { "type": { "const": "key_combo" }, "keys": { "type": "string" } }, "required": ["type", "keys"], "additionalProperties": false },
                                { "type": "object", "properties": { "type": { "const": "scroll" }, "dy": { "type": "integer" } }, "required": ["type", "dy"], "additionalProperties": false }
                            ]
                        }
                    },
                    "required": ["window_title", "action"],
                    "additionalProperties": false
                }
            },
            {
                "name": "trip_policy_latch",
                "description": "Stop this MCP process from returning further advisory policy approvals. This does not stop actions in other processes.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            },
            {
                "name": "policy_latch_status",
                "description": "Report whether this MCP process's advisory policy latch has been tripped.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }
        ]
    }))
}

fn tool_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(server: &mut McpServer, value: Value) -> Value {
        let line = server.handle_line(&value.to_string()).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn initialized_server() -> McpServer {
        let mut server = McpServer::new();
        request(
            &mut server,
            json!({
                "jsonrpc": "2.0", "id": "init",
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" }
                }
            }),
        );
        assert!(server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());
        server
    }

    fn call(server: &mut McpServer, id: Value, name: &str, arguments: Value) -> Value {
        request(
            server,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
    }

    #[test]
    fn parses_escaped_string_and_numeric_ids() {
        let mut server = initialized_server();
        let string_response = request(
            &mut server,
            json!({ "jsonrpc": "2.0", "id": "quoted \"id\"", "method": "ping" }),
        );
        assert_eq!(string_response["id"], "quoted \"id\"");
        let number_response = request(
            &mut server,
            json!({ "jsonrpc": "2.0", "id": 42, "method": "ping" }),
        );
        assert_eq!(number_response["id"], 42);
    }

    #[test]
    fn advertises_schemas_and_rejects_unsupported_list_params() {
        let mut server = initialized_server();
        let listed = request(
            &mut server,
            json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/list" }),
        );
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let names = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            ["policy_check", "trip_policy_latch", "policy_latch_status"]
        );
        assert!(tools[0]["inputSchema"]["properties"]["action"]["oneOf"].is_array());

        let invalid = request(
            &mut server,
            json!({
                "jsonrpc": "2.0", "id": 9, "method": "tools/list",
                "params": { "unsupported": true }
            }),
        );
        assert_eq!(invalid["error"]["code"], -32602);
    }

    #[test]
    fn policy_check_uses_supplied_title_and_action() {
        let mut server = initialized_server();
        let allow = call(
            &mut server,
            json!(1),
            "policy_check",
            json!({ "window_title": "Chrome", "action": { "type": "click", "x": 3, "y": 8 } }),
        );
        assert_eq!(allow["result"]["isError"], false);
        assert!(allow["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("POLICY_ACCEPTED_UNVERIFIED_IDENTITY:"));

        let deny = call(
            &mut server,
            json!(2),
            "policy_check",
            json!({ "window_title": "Unknown", "action": { "type": "click", "x": 3, "y": 8 } }),
        );
        assert_eq!(deny["result"]["isError"], true);
        assert!(deny["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("POLICY_DENIED:"));
    }

    #[test]
    fn advisory_policy_calls_do_not_consume_action_rate_budget() {
        let mut server = initialized_server();
        server.engine.cfg.max_actions_per_minute = 1;
        for id in 1..=5 {
            let response = call(
                &mut server,
                json!(id),
                "policy_check",
                json!({ "window_title": "Chrome", "action": { "type": "click", "x": 1, "y": 1 } }),
            );
            assert_eq!(response["result"]["isError"], false);
        }
        let action = ActionKind::Click { x: 1, y: 1 };
        assert_eq!(
            server
                .engine
                .authorize_action("Chrome", &action, std::time::Instant::now()),
            PolicyDecision::Allow
        );
        assert!(matches!(
            server
                .engine
                .authorize_action("Chrome", &action, std::time::Instant::now()),
            PolicyDecision::Deny(reason) if reason.contains("Rate limit")
        ));
    }

    #[test]
    fn rejects_bad_params_methods_and_tools() {
        let mut server = initialized_server();
        let unknown_method = request(
            &mut server,
            json!({ "jsonrpc": "2.0", "id": "m", "method": "tools/execute" }),
        );
        assert_eq!(unknown_method["error"]["code"], -32601);
        let unknown_tool = call(&mut server, json!("t"), "execute_action", json!({}));
        assert_eq!(unknown_tool["error"]["code"], -32602);
        let bad_action = call(
            &mut server,
            json!("p"),
            "policy_check",
            json!({ "window_title": "Chrome", "action": { "type": "click", "x": 1 } }),
        );
        assert_eq!(bad_action["error"]["code"], -32602);
        let escaped =
            server.handle_line(r#"{"jsonrpc":"2.0","id":"bad","method":"ping","params":{"x":}}"#);
        assert!(escaped.unwrap().contains("-32700"));
    }

    #[test]
    fn policy_latch_stops_advisory_checks_and_has_no_reset_tool() {
        let mut server = initialized_server();
        let trip = call(&mut server, json!(1), "trip_policy_latch", json!({}));
        assert_eq!(trip["result"]["isError"], false);
        assert!(trip["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("does not execute UI actions"));
        let status = call(&mut server, json!(2), "policy_latch_status", json!({}));
        assert!(status["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("latch is tripped"));
        let denied = call(
            &mut server,
            json!(3),
            "policy_check",
            json!({ "window_title": "Chrome", "action": { "type": "click", "x": 1, "y": 1 } }),
        );
        assert_eq!(denied["result"]["isError"], true);
        let reset = call(&mut server, json!(4), "reset_policy_latch", json!({}));
        assert_eq!(reset["error"]["code"], -32602);
        assert!(server.policy_latch.is_tripped());
    }
}
