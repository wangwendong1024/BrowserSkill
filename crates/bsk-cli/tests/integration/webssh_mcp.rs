use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::support::{bsk_bin, short_tempdir};

const TOOL: &str = "bsk_webssh";
const TARGET: &str = "test-bastion-01";
const CANARY: &str = "fake-private-terminal-input";

struct McpProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u32,
}

impl McpProcess {
    async fn start(home: &Path, enabled: bool) -> Self {
        let mut command = Command::new(bsk_bin());
        command
            .arg("mcp")
            .env("BSK_HOME", home)
            .env("BSK_AUTO_START", "0")
            .env("BSK_AUTO_UPDATE", "off")
            .env_remove("BSK_RECIPES")
            .env_remove("BSK_WEBSSH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        if enabled {
            command.env("BSK_WEBSSH", "1");
        }

        let mut child = command.spawn().expect("start bsk mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        let mut mcp = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let handshake = mcp
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "webssh-policy-test", "version": "1.0" }
                }),
            )
            .await;
        assert!(handshake["result"]["protocolVersion"].is_string());
        mcp.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        mcp
    }

    async fn send(&mut self, frame: Value) {
        let mut line = serde_json::to_vec(&frame).expect("encode mcp frame");
        line.push(b'\n');
        self.stdin.write_all(&line).await.expect("write mcp frame");
        self.stdin.flush().await.expect("flush mcp frame");
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(15), self.stdout.read_line(&mut line))
            .await
            .expect("mcp response timed out")
            .expect("read mcp response");
        let reply: Value = serde_json::from_str(&line).expect("decode mcp response");
        assert_eq!(reply["id"], id, "unexpected reply to {method}: {reply}");
        reply
    }

    async fn list(&mut self) -> Vec<Value> {
        self.request("tools/list", json!({})).await["result"]["tools"]
            .as_array()
            .expect("tools/list result")
            .clone()
    }

    async fn call(&mut self, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": TOOL, "arguments": arguments}))
            .await
    }

    async fn call_ok(&mut self, arguments: Value) -> Value {
        let reply = self.call(arguments).await;
        assert!(reply["error"].is_null(), "unexpected RPC error: {reply}");
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .expect("tool result text");
        serde_json::from_str(text).expect("tool result JSON")
    }

    async fn finish(mut self) {
        drop(self.stdin);
        let exit = tokio::time::timeout(Duration::from_secs(15), self.child.wait())
            .await
            .expect("mcp shutdown timed out")
            .expect("wait for mcp shutdown");
        assert!(exit.success(), "unexpected mcp exit: {exit}");
    }
}

#[tokio::test]
async fn webssh_policy_is_opt_in_and_audits_only_safe_metadata() {
    let home = short_tempdir();
    let mut disabled = McpProcess::start(home.path(), false).await;
    let base_tools = disabled.list().await;
    assert_eq!(base_tools.len(), 11);
    assert!(base_tools.iter().all(|tool| tool["name"] != TOOL));
    let unavailable = disabled.call(json!({"action": "policy"})).await;
    assert_eq!(unavailable["error"]["code"], -32602);
    assert!(!home.path().join("webssh").exists());
    disabled.finish().await;

    let mut mcp = McpProcess::start(home.path(), true).await;
    let enabled_tools = mcp.list().await;
    assert_eq!(enabled_tools.len(), base_tools.len() + 1);
    assert_eq!(&enabled_tools[..base_tools.len()], base_tools.as_slice());
    let tool = enabled_tools.last().expect("Web SSH tool definition");
    assert_eq!(tool["name"], TOOL);
    assert_eq!(tool["inputSchema"]["type"], "object");
    assert_eq!(tool["inputSchema"]["required"], json!(["action"]));

    let policy = mcp.call_ok(json!({"action": "policy"})).await;
    assert_eq!(policy["mode"], "read_only_allowlist");
    assert_eq!(policy["remote_execution"], false);
    assert!(
        policy["allowed_exact_commands"]
            .as_array()
            .expect("advertised command list")
            .contains(&json!("hostname"))
    );
    assert!(!home.path().join("webssh").exists());

    let allowed = mcp
        .call_ok(json!({"action": "validate", "target_label": TARGET, "command": "hostname"}))
        .await;
    assert_eq!(allowed["allowed"], true, "{allowed}");
    assert_eq!(allowed["command"], "hostname");
    let check_id = allowed["check_id"].as_str().expect("allowed check ID");

    let denied = mcp
        .call_ok(json!({"action": "validate", "target_label": TARGET, "command": CANARY}))
        .await;
    assert_eq!(denied["allowed"], false, "{denied}");
    assert!(denied["command"].is_null(), "{denied}");
    assert!(!denied.to_string().contains(CANARY));

    let invalid = mcp
        .call(json!({"action": "record", "check_id": check_id, "outcome": CANARY}))
        .await;
    assert!(
        invalid["error"].is_object() || invalid["result"]["isError"] == true,
        "invalid outcome was accepted: {invalid}"
    );
    assert!(!invalid.to_string().contains(CANARY));

    mcp.call_ok(json!({"action": "record", "check_id": check_id, "outcome": "observed_success"}))
        .await;
    mcp.finish().await;

    let mut mcp = McpProcess::start(home.path(), true).await;
    let report = mcp
        .call_ok(json!({"action": "report", "target_label": TARGET}))
        .await;
    assert_eq!(report["target_label"], TARGET);
    let checks = report["checks"].as_array().expect("report checks");
    assert_eq!(checks.len(), 2, "{report}");
    let observed = checks
        .iter()
        .find(|check| check["check_id"] == check_id)
        .expect("report includes the recorded check");
    assert_eq!(observed["command"], "hostname");
    assert_eq!(observed["outcome"], "observed_success");
    let rejected = checks
        .iter()
        .find(|check| check["allowed"] == false)
        .expect("report includes the policy rejection");
    assert!(rejected["outcome"].is_null());
    assert!(!report.to_string().contains(CANARY));

    let unrelated = mcp
        .call_ok(json!({"action": "report", "target_label": "test-bastion-02"}))
        .await;
    assert_eq!(unrelated["checks"], json!([]));

    let audit = std::fs::read_to_string(home.path().join("webssh/operations.jsonl"))
        .expect("read local JSONL audit");
    assert!(!audit.contains(CANARY));
    assert!(audit.contains(check_id));
    mcp.finish().await;
}
