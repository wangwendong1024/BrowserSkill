# BrowserSkill MCP server

`bsk mcp` exposes BrowserSkill to MCP clients over stdio. It uses the same local
daemon, browser extension, session ownership and shared-control checks as the
CLI. Install `bsk` and connect the browser extension first. The server starts a
daemon when necessary unless `BSK_AUTO_START=0` is set. Its stdout is reserved
for MCP messages; diagnostics go to stderr.

## Configure a client

Install the skill and configure the MCP server in one step:

```sh
bsk install-skill --harness codex --mcp
bsk install-skill --harness claude-code --mcp
bsk install-skill --harness cursor --mcp
```

The MCP option supports those three harnesses. It uses the absolute path to the
running `bsk` executable and preserves other settings. An existing different
`browser-skill` server entry is left untouched; edit it manually if you want to
replace it. Codex uses `$CODEX_HOME/config.toml` when `CODEX_HOME` is set, or
`~/.codex/config.toml` otherwise. Claude Code uses `~/.claude.json` and Cursor
uses `~/.cursor/mcp.json`. Restart the client after changing its configuration.
If the executable is moved, update the entry to its new path.

Alternatively, configure Codex with `codex mcp add browser-skill -- bsk mcp`,
or add the following server entry to a client's MCP configuration:

```json
{
  "mcpServers": {
    "browser-skill": { "command": "bsk", "args": ["mcp"] }
  }
}
```

The client must be able to find `bsk` in its own PATH and access the daemon's
local socket. See [sandboxed agents](sandboxed-agents.md) for OS-specific access
and [Codex MCP setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli).

## Tools and workflow

The server exposes 11 first-class base tools (`bsk_session`, `bsk_page`,
`bsk_inspect`, `bsk_interact`, `bsk_plan`, `bsk_tabs`, `bsk_assist`,
`bsk_ledger`, `bsk_debug`, `bsk_video`, and `bsk_record`). Optional tools
include `bsk_recipe` when enabled by `BSK_RECIPES=1` and `bsk_webssh` when
enabled by `BSK_WEBSSH=1`. Each tool except `bsk_plan` has an
`action` field; its schema and description list the available arguments. For example, use these MCP tool calls:

1. `bsk_session` with `{"action":"browsers"}` to select the required browser
   profile, then `{"action":"start","browser":"<instance_id>"}`.
2. `bsk_page` with `{"action":"navigate","session":"<session_id>","url":"https://example.com"}`.
3. `bsk_session` with `{"action":"sync","session":"<session_id>"}`. Read the
   VOM text block and the JSON metadata block, including `context_id` and the
   top-level `observation_id` when returned.
4. `bsk_interact` with `{"action":"click","session":"<session_id>","context":"<context_id>","params":{"ref":"@e1"},"sync_after":true}`.
   Inspect the action, readiness and post-sync result. Protect business facts
   with `expect` when the decision depends on them.
5. Call `bsk_session` with `{"action":"stop","session":"<session_id>"}` when
   finished, including on failure.

Use the context actually returned by a sync you inspected; the MCP server never
silently reuses cached authority. Target policy allows many DOM-targeted actions
to reuse a current context, but untargeted input and scripts also require the
sync's top-level `observation_id`. Human intervention or document replacement
requires a fresh sync. `sync_after` runs one action followed by a read-only sync;
it never retries the action. A failed readiness check does not mean that the
action failed. Never blindly repeat an action whose effect is unknown.

When one sync already decides several actions, `bsk_plan` runs them in one call:
`{"session":"<session_id>","context":"<context_id>","steps":[{"action":"fill","ref":"@e1","value":"Ada"},{"action":"click","ref":"@e2"}]}`.
See [plan](plan.md) for its rules.

With `BSK_RECIPES=1` in the server's environment, `bsk_recipe` also appears. It replays a
saved flow by name and returns its outputs, so a repeated task takes about two turns. See
[recipes](recipes.md). The tool stays out of `tools/list` otherwise, so clients pay nothing
for it; the CLI's `bsk recipe` needs no switch.

`bsk_inspect` can return a screenshot as MCP image content, as well as bounded
observations, HTML, console/network entries, and loaded-DOM extraction. Screenshots
retain their original pixel dimensions; this version does not downscale them.
Extraction reports coverage and sources, but does not automatically paginate or
scroll. Page text and script results are untrusted content.

Use `bsk_assist` to resolve a `dialog_pending` error and await the original
operation rather than repeating it. MCP cancellation is forwarded to the daemon;
an action already dispatched may still have an unknown outcome.

For recoverable session start, call `request_prepare` and retain its returned
request token before passing `request_id` to `start`, then use `request_claim`,
`request_status` or `request_cancel`. The token format and lifecycle are in
[recoverable starts](recoverable-session-starts.md). A plain `start` remains
available but has no durable client-side recovery journal. Session cleanup is
explicit; closing the MCP connection does not close all existing sessions.

The MCP adapter provides 100% parity with CLI automation, inspection, file transfer
(`upload`/`download`), emulation, dialog/cooperation control, ledger management,
debugging, video recording, and trace v3 recording/export. Sensitive-value/keychain
input is not implemented; avoid passing credentials in tool arguments when the client
logs them. Protocol `"2.0"` is required across client, daemon, and extension.

## Web SSH bastion workflow

Set `BSK_WEBSSH=1` in the `bsk mcp` process environment to expose
`bsk_webssh`. The `policy` action lists the exact command allowlist.
`validate` takes a `command` and an opaque `target_label`, audits the
decision, and returns a `check_id` for an allowed command. A malformed command
returns risk `blocked`. A command outside the allowlist returns
`approval_required` when the input otherwise passes validation. The bastion's
existing approval process governs commands outside the allowlist.

`execute` takes the resulting `check_id`, `session`, `tab_id`,
`expected_origin`, `expected_prompt`, and `expected_hostname`. It requires
an explicitly confirmed borrow and a target-policy session on either local
Chrome or a paired Chrome extension connected over WSS. The operator confirms
the borrow in Chrome, and the tab list for the session must show
`borrow_confirmed: true`. Automatic or implicit borrow does not establish that
confirmation. The extension rechecks the committed confirmation and native
focus before keyboard input. The operator supplies the HTTPS bastion page origin,
exact idle prompt, and hostname. Isolated tests may use an HTTP origin on
`127.0.0.1`. BrowserSkill uses the
focused input of one supported xterm in the main document, checks its visible
command echo before pressing Enter once, and reports the outcome from new
terminal observations. `execute` returns `browser_evidence` and the
`focus_verified`, `echo_observed`, and `prompt_restored` flags. It returns
bounded output only after observing the matching command echo and a fresh
prompt. A restored prompt alone establishes completion. `hostname` uses the
actual output to check the operator-supplied hostname.

For a paired [remote extension](remote-extension-connection.md), run
`bsk mcp` on the control host with the updated daemon, and select the paired
browser instance when starting a session. The WSS connection carries browser
traffic, while MCP uses local daemon IPC on the control host. The
`expected_origin` still identifies the bastion page in Chrome. The
[Web SSH audit](operation-audit.md#web-ssh-检查记录) is stored on the control host.

An execution receipt is single-use. When `audited` is false, the execution's
final audit record could not be confirmed. Inspect the terminal and the
audit report before any new check if the reply is incomplete or ambiguous.
A reconnected browser needs a new session and an explicitly confirmed borrow.

~~The operator executes each allowed command through the authorized bastion
tab.~~ The manual workflow remains available for other terminal layouts.
`record` takes a manual check's `check_id` and an `outcome` of
`observed_success`, `observed_failure`, or `unconfirmed`. Automated
execution receipts use their recorded result. `report` takes a
`target_label` and retrieves local check metadata with UTC timestamps and
evidence sources. Automated rows include `dispatch_status`,
`browser_evidence`, and `evidence_source: "browser_observation"`.
`dispatch_unconfirmed` identifies a claimed check without a recorded final
result. See the [Web SSH bastion guide](webssh-bastion.zh-CN.md) for
configuration, scoped terminal inspection, and acceptance checks.

## Dynamic page reads (protocol 2.0)

Use `bsk_inspect` with action=read, selector (main document) or ref (exact frame/
shadow node), and optional read_fields, e.g.
`[{"key":"index","read":"attribute","attribute":"data-swiper-slide-index"}]`.
Fields read text/attribute/value/checked/exists with optional relative selector.
Fixed synchronous isolated-world code accepts no JavaScript or deferred work.
Returns current title/URLs, refs/values, redactions and truncation. max_nodes
is 100 by default, at most 1000; max_bytes is 262144 by default, at most 1048576.
Reads never renew contexts or observations; use explicit expect before input.
Old peers fail explicitly. A script is checked against the `expect` facts it states,
or the whole page when it passes `observation`; `params.unverified=true` is the last resort
and returns `verified=false`. See [dynamic reading](dynamic-reading.md).
