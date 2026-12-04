//! Guarded native input for one read-only command in an approved Web SSH tab.

use std::time::Duration;

use bsk_protocol::Method;
use bsk_protocol::system::{RunLog, SessionListResult};
use bsk_protocol::tools::{
    BorrowConfirmationPolicy, ControlPolicy, FocusResult, PressResult, ReadResult, TabListResult,
    TabScope,
};
use reqwest::Url;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep};

use super::tools::Link;
use super::webssh::{self, BrowserEvidence, ExecuteArgs};
use crate::cli::business_rpc::ClientContext;
use crate::cli::error::CliError;

const TERMINAL: &str = ".xterm";
const INPUT: &str = ".xterm textarea.xterm-helper-textarea";
const ROWS: &str = ".xterm .xterm-rows > div";
const RPC_TIMEOUT: Duration = Duration::from_secs(3);
const ECHO_TIMEOUT: Duration = Duration::from_secs(2);
const OUTPUT_TIMEOUT: Duration = Duration::from_secs(6);
const EXECUTION_TIMEOUT: Duration = Duration::from_secs(25);
static BROWSER_CHECK: Mutex<()> = Mutex::const_new(());

fn invalid(message: &'static str) -> CliError {
    CliError::invalid_params(anyhow::anyhow!(message))
}

pub(super) fn validate(args: &ExecuteArgs) -> Result<(), CliError> {
    if uuid::Uuid::parse_str(&args.check_id).is_err()
        || args.session.is_empty()
        || args.session.len() > 128
        || args.session.chars().any(char::is_control)
        || args.tab_id <= 0
    {
        return Err(invalid(
            "a check receipt, explicit session and positive tab_id are required",
        ));
    }
    let url = Url::parse(&args.expected_origin)
        .map_err(|_| invalid("expected_origin must be a bastion origin"))?;
    if url.origin().ascii_serialization() != args.expected_origin
        || (url.scheme() != "https"
            && !(url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
    {
        return Err(invalid(
            "expected_origin must be an HTTPS origin or HTTP loopback origin",
        ));
    }
    let host = &args.expected_hostname;
    let prompt = args.expected_prompt.trim_end_matches(' ');
    if host.is_empty()
        || host.len() > 253
        || !host.as_bytes()[0].is_ascii_alphanumeric()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        || prompt.len() > 240
        || prompt.chars().any(char::is_control)
        || !prompt.ends_with(['$', '#'])
        || !prompt.contains(&format!("@{host}:"))
    {
        return Err(invalid(
            "expected_prompt must be the known user@hostname:path shell prompt for expected_hostname",
        ));
    }
    Ok(())
}

struct Terminal<'a> {
    link: &'a Link,
    scope: Option<&'a str>,
    args: &'a ExecuteArgs,
    context: String,
}

impl Terminal<'_> {
    fn ctx(&self, context: Option<String>) -> ClientContext {
        ClientContext::for_mcp(self.scope, None, context, Vec::new(), None, None)
    }

    async fn verify_borrow(&self) -> Result<(), CliError> {
        let ctx = self.ctx(None);
        let sessions: SessionListResult = decode(
            self.link
                .rpc(&ctx, Method::SessionList, json!({}), RPC_TIMEOUT)
                .await?,
        )?;
        let session = sessions
            .sessions
            .iter()
            .find(|session| session.session_id == self.args.session);
        if !session
            .and_then(|s| s.interaction)
            .is_some_and(|p| p.borrow_confirmation == BorrowConfirmationPolicy::Always)
        {
            return Err(invalid(
                "the selected session must require explicit tab borrow confirmation",
            ));
        }
        let log: RunLog = decode(
            self.link
                .rpc(
                    &ctx,
                    Method::SessionRunLog,
                    json!({"session_id": self.args.session}),
                    RPC_TIMEOUT,
                )
                .await?,
        )?;
        if !log.borrowed_tabs.contains(&self.args.tab_id) {
            return Err(invalid(
                "the selected tab must first be explicitly borrowed",
            ));
        }
        let tabs: TabListResult = decode(
            self.link
                .rpc(
                    &ctx,
                    Method::ToolTabList,
                    json!({"session_id": self.args.session, "scope": "agent"}),
                    RPC_TIMEOUT,
                )
                .await?,
        )?;
        let tab = tabs
            .tabs
            .iter()
            .find(|tab| tab.tab_id == self.args.tab_id && tab.scope == Some(TabScope::Agent))
            .ok_or_else(|| invalid("the selected tab must belong to the authorized session"))?;
        if tab.borrow_confirmed != Some(true) {
            return Err(invalid(
                "borrow this tab again and approve the request in the updated browser extension",
            ));
        }
        if tab.active != Some(true)
            || !tab
                .url
                .as_deref()
                .is_some_and(|url| self.matches_origin(url))
        {
            return Err(invalid(
                "the authorized bastion tab must be active at the expected origin",
            ));
        }
        Ok(())
    }

    fn matches_origin(&self, url: &str) -> bool {
        Url::parse(url)
            .is_ok_and(|url| url.origin().ascii_serialization() == self.args.expected_origin)
    }

    async fn sync(&mut self) -> Result<(), CliError> {
        let reply = self
            .link
            .rpc(
                &self.ctx(None),
                Method::ToolCooperate,
                json!({"session_id": self.args.session, "tab_id": self.args.tab_id,
                   "action": "sync", "control_policy": ControlPolicy::Target, "max_tokens": 512}),
                RPC_TIMEOUT,
            )
            .await?;
        if reply["tab_id"].as_i64() != Some(self.args.tab_id)
            || reply["control_policy"] != "target"
            || reply["state"]["mode"] != "ready"
        {
            return Err(invalid(
                "the authorized tab must be ready under target control",
            ));
        }
        self.context = reply["context_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| invalid("the bastion tab returned no current control context"))?
            .to_owned();
        Ok(())
    }

    async fn read(&self, selector: &str, max_nodes: u32) -> Result<ReadResult, CliError> {
        // Do not read the input value or page body. Web SSH output comes from
        // the narrow terminal row selector only.
        let field = if selector == ROWS { "text" } else { "exists" };
        let sampled: ReadResult = decode(
            self.link
                .rpc(
                    &self.ctx(None),
                    Method::ToolRead,
                    json!({"session_id": self.args.session, "tab_id": self.args.tab_id,
                   "context_id": self.context, "selector": selector, "max_nodes": max_nodes,
                   "max_bytes": 32768, "fields": [{"key": "sample", "read": field}],
                   "timeout_ms": 1500}),
                    RPC_TIMEOUT,
                )
                .await?,
        )?;
        if sampled.tab_id != self.args.tab_id
            || !self.matches_origin(&sampled.page_url)
            || sampled.page_url != sampled.frame_url
            || sampled.truncated
            || sampled.items.iter().any(|item| !item.redacted.is_empty())
        {
            return Err(invalid(
                "the authorized terminal DOM sample was stale, incomplete or redacted",
            ));
        }
        Ok(sampled)
    }

    async fn require_one(&self, selector: &str) -> Result<(), CliError> {
        if self.read(selector, 2).await?.items.len() != 1 {
            return Err(invalid(
                "one unambiguous, focusable xterm terminal is required",
            ));
        }
        Ok(())
    }

    async fn rows(&self) -> Result<Vec<String>, CliError> {
        self.read(ROWS, 200)
            .await?
            .items
            .into_iter()
            .map(|item| {
                item.values
                    .get("sample")
                    .and_then(Value::as_str)
                    .filter(|row| row.len() <= 2048 && !row.chars().any(char::is_control))
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("terminal rows must contain bounded plain DOM text"))
            })
            .collect()
    }

    fn press_condition(&self, index: usize, text: &str) -> Value {
        json!({"target": format!(".xterm .xterm-rows > div:nth-child({})", index + 1),
               "field": "text", "equals": text})
    }

    async fn focus(&self, index: usize, line: &str) -> Result<(), CliError> {
        let response: FocusResult = decode(self.link.rpc(
            &self.ctx(Some(self.context.clone())), Method::ToolFocus,
            json!({"session_id": self.args.session, "tab_id": self.args.tab_id, "selector": INPUT,
                   "timeout_ms": 1500, "expect": [self.press_condition(index, line)]}),
            RPC_TIMEOUT,
        ).await?)?;
        if !response.focused || response.tab_id != self.args.tab_id || !response.dialogs.is_empty()
        {
            return Err(invalid("the expected terminal did not keep focus"));
        }
        Ok(())
    }

    async fn press(&self, key: &str, index: usize, line: &str) -> Result<(), CliError> {
        let response: PressResult = decode(self.link.rpc(
            &self.ctx(Some(self.context.clone())), Method::ToolPress,
            // Target-policy press pins the concrete node and rechecks its native
            // focus and the expected row immediately before key dispatch.
            json!({"session_id": self.args.session, "tab_id": self.args.tab_id, "selector": INPUT,
                   "require_borrowed_focus": true,
                   "key": key, "timeout_ms": 1500, "expect": [self.press_condition(index, line)]}),
            RPC_TIMEOUT,
        ).await?)?;
        if response.tab_id != self.args.tab_id
            || response.key != if key == "Space" { " " } else { key }
            || !response.modifiers.is_empty()
            || !response.dialogs.is_empty()
        {
            return Err(invalid("terminal input receipt was uncertain"));
        }
        Ok(())
    }

    async fn wait_for<T>(
        &self,
        timeout: Duration,
        total: Instant,
        mut evidence: impl FnMut(&[String]) -> Option<T>,
    ) -> Result<T, CliError> {
        let deadline = (Instant::now() + timeout).min(total);
        loop {
            let rows = tokio::time::timeout_at(deadline, self.rows())
                .await
                .map_err(|_| invalid("fresh terminal evidence was not available in time"))??;
            if let Some(result) = evidence(&rows) {
                return Ok(result);
            }
            tokio::time::timeout_at(deadline, sleep(Duration::from_millis(60)))
                .await
                .map_err(|_| invalid("fresh terminal evidence was not available in time"))?;
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(reply: Value) -> Result<T, CliError> {
    serde_json::from_value(reply).map_err(|_| invalid("unexpected browser response"))
}

fn display_text(value: &str) -> String {
    value.replace('\u{00a0}', " ")
}

fn last_line(rows: &[String]) -> Option<usize> {
    rows.iter()
        .rposition(|row| !display_text(row).trim().is_empty())
}

fn matches_line(line: &str, prompt: &str, command: &str) -> bool {
    display_text(line)
        .strip_prefix(prompt)
        .is_some_and(|suffix| suffix.trim_matches(' ') == command.trim_end_matches(' '))
}

struct Evidence {
    status: BrowserEvidence,
    focused: bool,
    echoed: bool,
    output: Option<Vec<String>>,
}

async fn drive(
    terminal: &mut Terminal<'_>,
    rows: &[String],
    index: usize,
    prompt: &str,
    command: &str,
    evidence: &mut Evidence,
) -> Result<(), CliError> {
    let total = Instant::now() + EXECUTION_TIMEOUT;
    terminal.focus(index, &rows[index]).await?;
    evidence.focused = true;
    terminal.sync().await?;
    let mut prefix = String::new();
    let mut line = rows[index].clone();
    for key in command.chars() {
        if Instant::now() >= total {
            return Err(invalid("terminal diagnostic exceeded its time budget"));
        }
        evidence.status = BrowserEvidence::InputUnconfirmed;
        let printable = key.to_string();
        terminal
            .press(if key == ' ' { "Space" } else { &printable }, index, &line)
            .await?;
        prefix.push(key);
        line = terminal
            .wait_for(ECHO_TIMEOUT, total, |after| {
                (last_line(after) == Some(index)
                    && after[..index] == rows[..index]
                    && matches_line(&after[index], prompt, &prefix))
                .then(|| after[index].clone())
            })
            .await?;
    }
    evidence.echoed = true;
    // Confirm the approved tab again before submitting the exact visible draft.
    terminal.verify_borrow().await?;
    evidence.status = BrowserEvidence::SubmittedUnconfirmed;
    terminal.press("Enter", index, &line).await?;
    let output = terminal
        .wait_for(OUTPUT_TIMEOUT, total, |after| {
            let last = last_line(after)?;
            (last > index
                && after[..index] == rows[..index]
                && after[index] == line
                && matches_line(&after[last], prompt, ""))
            .then(|| {
                after[index + 1..last]
                    .iter()
                    .map(|row| display_text(row).trim_end().to_owned())
                    .collect::<Vec<_>>()
            })
        })
        .await?;
    evidence.status = if command == "hostname" {
        match output.as_slice() {
            [hostname] if hostname == &terminal.args.expected_hostname => {
                BrowserEvidence::HostnameMatched
            }
            [hostname] if !hostname.is_empty() => BrowserEvidence::HostnameMismatch,
            _ => BrowserEvidence::Completed,
        }
    } else {
        BrowserEvidence::Completed
    };
    evidence.output = Some(output);
    Ok(())
}

pub(super) async fn execute(
    link: &Link,
    scope: Option<&str>,
    args: ExecuteArgs,
) -> Result<Value, CliError> {
    let _guard = BROWSER_CHECK
        .try_lock()
        .map_err(|_| invalid("another Web SSH check is in progress"))?;
    let prompt = args.expected_prompt.trim_end_matches(' ');
    let mut terminal = Terminal {
        link,
        scope,
        args: &args,
        context: String::new(),
    };
    terminal.verify_borrow().await?;
    terminal.sync().await?;
    terminal.require_one(TERMINAL).await?;
    terminal.require_one(INPUT).await?;
    let rows = terminal.rows().await?;
    let index = last_line(&rows)
        .filter(|&index| matches_line(&rows[index], prompt, ""))
        .ok_or_else(|| invalid("the authorized terminal is missing its expected empty prompt"))?;
    let check_id = args.check_id.clone();
    let command = tokio::task::spawn_blocking(move || webssh::claim_browser(&check_id))
        .await
        .map_err(|_| invalid("could not claim the Web SSH audit receipt"))??;
    let mut evidence = Evidence {
        status: BrowserEvidence::NotSent,
        focused: false,
        echoed: false,
        output: None,
    };
    let drive_error = drive(&mut terminal, &rows, index, prompt, &command, &mut evidence)
        .await
        .err()
        .and_then(|error| error.code());
    let status = evidence.status;
    let check_id = args.check_id.clone();
    let audited = tokio::task::spawn_blocking(move || webssh::finish_browser(&check_id, status))
        .await
        .is_ok_and(|ret| ret.is_ok());
    Ok(json!({
        "check_id": args.check_id, "command": command, "browser_evidence": status,
        "outcome": status.outcome(), "dispatch_status": status.dispatch_status(),
        "browser_error_code": drive_error,
        "focus_verified": evidence.focused, "echo_observed": evidence.echoed,
        "prompt_restored": evidence.output.is_some(), "output": evidence.output, "audited": audited,
        "next_step": if !audited || evidence.output.is_none() {
            Some("Inspect the terminal and audit report before taking any further action. Do not repeat this check.")
        } else { None },
    }))
}
