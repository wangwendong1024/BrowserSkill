//! Local command policy and metadata audit for operator-led WebSSH checks.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::cli::error::CliError;

const ALLOWLIST: &[&str] = &[
    "hostname", "whoami", "id", "date", "uptime", "uname -a", "df -h", "free -h", "pwd", "ls",
];
const MAX_AUDIT_BYTES: usize = 1024 * 1024;
const OUTCOME_RESERVE_BYTES: usize = 192;
const EVIDENCE_SOURCE: &str = "caller_observation";

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum WebSshArgs {
    /// Read the local command policy.
    Policy {},
    /// Check an exact command and record the decision.
    Validate {
        command: String,
        /// A nonsecret asset alias, 1–80 ASCII letters, digits, dots, underscores or hyphens.
        target_label: String,
    },
    /// Record the outcome the caller observed after an operator-led check.
    Record { check_id: String, outcome: Outcome },
    /// Read local check decisions and reported outcomes for one asset.
    Report { target_label: String },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    ObservedSuccess,
    ObservedFailure,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Denial {
    InvalidCommand,
    NotAllowlisted,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
enum Decision {
    Allowed { check_id: Uuid, command: String },
    Denied { reason: Denial },
}

impl Decision {
    fn for_command(command: &str) -> Self {
        if let Some(&canonical) = ALLOWLIST.iter().find(|&&candidate| candidate == command) {
            return Self::Allowed {
                check_id: Uuid::new_v4(),
                command: canonical.to_owned(),
            };
        }
        let safe_shape = command.len() <= 300
            && !command.trim().is_empty()
            && command
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" -_./".contains(&byte));
        let reason = if safe_shape {
            Denial::NotAllowlisted
        } else {
            Denial::InvalidCommand
        };
        Self::Denied { reason }
    }

    fn response(&self) -> Value {
        match self {
            Self::Allowed { check_id, command } => json!({
                "allowed": true, "risk": "read_only", "reason": "allowlisted",
                "command": command, "check_id": check_id,
            }),
            Self::Denied { reason } => json!({
                "allowed": false,
                "risk": match reason {
                    Denial::InvalidCommand => "blocked",
                    Denial::NotAllowlisted => "approval_required",
                },
                "reason": reason, "command": null, "check_id": null,
            }),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Check {
        checked_at: String,
        target_label: String,
        verdict: Decision,
    },
    Record {
        check_id: Uuid,
        recorded_at: String,
        outcome: Outcome,
    },
}

struct RecordedOutcome {
    recorded_at: String,
    outcome: Outcome,
}

struct Check {
    checked_at: String,
    target_label: String,
    verdict: Decision,
    recorded: Option<RecordedOutcome>,
}

impl Check {
    fn response(&self) -> Value {
        let mut row = self.verdict.response();
        row["checked_at"] = json!(self.checked_at);
        if let Some(recorded) = &self.recorded {
            row["outcome"] = json!(recorded.outcome);
            row["recorded_at"] = json!(recorded.recorded_at);
        } else {
            row["outcome"] = match self.verdict {
                Decision::Allowed { .. } => json!("pending"),
                Decision::Denied { .. } => Value::Null,
            };
            row["recorded_at"] = Value::Null;
        }
        row
    }
}

#[derive(Default)]
struct Audit {
    bytes: Vec<u8>,
    checks: Vec<Check>,
    allowed: HashMap<Uuid, usize>,
    pending: usize,
}

impl Audit {
    fn read(path: &Path) -> Result<Self> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error).context("open WebSSH audit"),
        };
        ensure!(
            file.metadata()?.is_file(),
            "WebSSH audit is not a regular file"
        );
        let mut bytes = Vec::new();
        file.take((MAX_AUDIT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .context("read WebSSH audit")?;
        ensure!(
            bytes.len() <= MAX_AUDIT_BYTES,
            "WebSSH audit exceeds its 1 MiB limit"
        );

        let mut audit = Self::default();
        if !bytes.is_empty() {
            let lines = bytes
                .strip_suffix(b"\n")
                .context("incomplete WebSSH audit record")?;
            for line in lines.split(|byte| *byte == b'\n') {
                let event = serde_json::from_slice(line)
                    .map_err(|_| anyhow!("invalid WebSSH audit record"))?;
                audit.apply(event)?;
            }
        }
        audit.bytes = bytes;
        Ok(audit)
    }

    fn apply(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Check {
                checked_at,
                target_label,
                verdict,
            } => {
                ensure!(
                    valid_label(&target_label) && valid_timestamp(&checked_at),
                    "invalid WebSSH audit check"
                );
                if let Decision::Allowed { check_id, command } = &verdict {
                    ensure!(
                        ALLOWLIST.contains(&command.as_str()),
                        "invalid WebSSH audit command"
                    );
                    ensure!(
                        self.allowed.insert(*check_id, self.checks.len()).is_none(),
                        "duplicate WebSSH check receipt"
                    );
                    self.pending += 1;
                }
                self.checks.push(Check {
                    checked_at,
                    target_label,
                    verdict,
                    recorded: None,
                });
            }
            Event::Record {
                check_id,
                recorded_at,
                outcome,
            } => {
                let index = self
                    .allowed
                    .get(&check_id)
                    .context("orphan WebSSH audit outcome")?;
                let check = &mut self.checks[*index];
                ensure!(
                    check.recorded.is_none() && valid_timestamp(&recorded_at),
                    "invalid WebSSH audit outcome"
                );
                check.recorded = Some(RecordedOutcome {
                    recorded_at,
                    outcome,
                });
                self.pending -= 1;
            }
        }
        Ok(())
    }

    fn append(&mut self, dir: &Path, path: &Path, event: Event) -> Result<()> {
        let line = serde_json::to_vec(&event)?;
        self.apply(event)?;
        // Preserve space to record the outcomes of all receipts already handed out.
        ensure!(
            self.bytes.len() + line.len() + 1 + self.pending * OUTCOME_RESERVE_BYTES
                <= MAX_AUDIT_BYTES,
            "WebSSH audit is full; complete pending checks and archive operations.jsonl"
        );

        let mut staged = tempfile::NamedTempFile::new_in(dir).context("stage WebSSH audit")?;
        staged.write_all(&self.bytes)?;
        staged.write_all(&line)?;
        staged.write_all(b"\n")?;
        staged.as_file().sync_all().context("sync WebSSH audit")?;
        crate::cli::atomic_output::commit(&staged.into_temp_path(), path, true)
            .context("publish WebSSH audit")?;
        #[cfg(unix)]
        File::open(dir)?
            .sync_all()
            .context("sync WebSSH audit directory")?;
        Ok(())
    }
}

fn valid_label(label: &str) -> bool {
    label.len() <= 80
        && label.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn check_label(label: &str) -> Result<(), CliError> {
    if !valid_label(label) {
        return Err(CliError::invalid_params(anyhow!(
            "target_label must be a nonsecret ASCII asset alias of 1–80 letters, digits, dots, underscores or hyphens, with at least one letter or digit"
        )));
    }
    Ok(())
}

fn now() -> Result<String> {
    Ok(OffsetDateTime::now_utc().format(&Rfc3339)?)
}

fn valid_timestamp(value: &str) -> bool {
    OffsetDateTime::parse(value, &Rfc3339)
        .is_ok_and(|timestamp| timestamp.offset() == UtcOffset::UTC)
}

fn lock_audit(dir: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options
        .open(dir.join("operations.lock"))
        .context("open WebSSH audit lock")?;
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => return Ok(lock),
            // Windows ERROR_LOCK_VIOLATION is not classified as WouldBlock.
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || (cfg!(windows) && error.raw_os_error() == Some(33)) =>
            {
                if Instant::now() >= deadline {
                    bail!("WebSSH audit is busy");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error).context("lock WebSSH audit"),
        }
    }
}

fn create_audit_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .context("create private WebSSH audit directory")
}

fn report(audit: &Audit, target_label: &str) -> Value {
    let checks: Vec<_> = audit
        .checks
        .iter()
        .filter(|check| check.target_label == target_label)
        .map(Check::response)
        .collect();
    json!({
        "target_label": target_label,
        "evidence_source": EVIDENCE_SOURCE,
        "checks": checks,
    })
}

fn recorded_response(check_id: Uuid, outcome: Outcome, recorded_at: &str) -> Value {
    json!({
        "recorded": true,
        "check_id": check_id,
        "outcome": outcome,
        "recorded_at": recorded_at,
        "evidence_source": EVIDENCE_SOURCE,
    })
}

fn policy() -> Value {
    json!({
        "mode": "read_only_allowlist",
        "allowed_exact_commands": ALLOWLIST,
        "remote_execution": false,
        "audit_limit_bytes": MAX_AUDIT_BYTES,
    })
}

pub(super) fn run(args: WebSshArgs) -> Result<Value, CliError> {
    if matches!(args, WebSshArgs::Policy {}) {
        return Ok(policy());
    }
    let dir = crate::daemon::paths::bsk_home()?.join("webssh");
    run_at(&dir, args)
}

fn run_at(dir: &Path, args: WebSshArgs) -> Result<Value, CliError> {
    let path = dir.join("operations.jsonl");
    match args {
        WebSshArgs::Policy {} => Ok(policy()),
        WebSshArgs::Validate {
            command,
            target_label,
        } => {
            check_label(&target_label)?;
            create_audit_dir(dir)?;
            let _lock = lock_audit(dir)?;
            let mut audit = Audit::read(&path)?;
            let verdict = Decision::for_command(&command);
            let response = verdict.response();
            audit.append(
                dir,
                &path,
                Event::Check {
                    checked_at: now()?,
                    target_label,
                    verdict,
                },
            )?;
            Ok(response)
        }
        WebSshArgs::Record { check_id, outcome } => {
            let check_id = Uuid::parse_str(&check_id).map_err(|_| {
                CliError::invalid_params(anyhow!("check_id must be a WebSSH check receipt UUID"))
            })?;
            let unknown_receipt =
                || CliError::invalid_params(anyhow!("unknown WebSSH check receipt"));
            if !dir.try_exists().context("check WebSSH audit directory")? {
                return Err(unknown_receipt());
            }
            let _lock = lock_audit(dir)?;
            let mut audit = Audit::read(&path)?;
            let index = audit.allowed.get(&check_id).ok_or_else(unknown_receipt)?;
            if let Some(recorded) = &audit.checks[*index].recorded {
                if recorded.outcome == outcome {
                    return Ok(recorded_response(check_id, outcome, &recorded.recorded_at));
                }
                return Err(CliError::invalid_params(anyhow!(
                    "WebSSH check receipt already has a different outcome"
                )));
            }
            let recorded_at = now()?;
            let response = recorded_response(check_id, outcome, &recorded_at);
            audit.append(
                dir,
                &path,
                Event::Record {
                    check_id,
                    recorded_at,
                    outcome,
                },
            )?;
            Ok(response)
        }
        WebSshArgs::Report { target_label } => {
            check_label(&target_label)?;
            if !dir.try_exists().context("check WebSSH audit directory")? {
                return Ok(report(&Audit::default(), &target_label));
            }
            let _lock = lock_audit(dir)?;
            Ok(report(&Audit::read(&path)?, &target_label))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_arguments_deny_unknown_fields_even_for_policy() {
        assert!(serde_json::from_value::<WebSshArgs>(json!({"action": "policy"})).is_ok());
        assert!(
            serde_json::from_value::<WebSshArgs>(json!({"action": "policy", "unknown": "sample"}))
                .is_err()
        );
    }

    fn validate(dir: &Path, command: &str, label: &str) -> Result<Value, CliError> {
        run_at(
            dir,
            WebSshArgs::Validate {
                command: command.into(),
                target_label: label.into(),
            },
        )
    }

    fn record(dir: &Path, receipt: &Value, outcome: Outcome) -> Result<Value, CliError> {
        run_at(
            dir,
            WebSshArgs::Record {
                check_id: receipt["check_id"].as_str().unwrap().into(),
                outcome,
            },
        )
    }

    fn report_for(dir: &Path, label: &str) -> Value {
        run_at(
            dir,
            WebSshArgs::Report {
                target_label: label.into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn audits_only_allowlisted_commands_and_rejects_alias_shaped_paths() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("webssh");
        assert_eq!(report_for(&dir, "server-a")["checks"], json!([]));
        assert!(!dir.exists());

        for &command in ALLOWLIST {
            let result = validate(&dir, command, "server-a").unwrap();
            assert_eq!(result["allowed"], true);
            assert_eq!(result["command"], command);
        }
        for command in [
            "HOSTNAME",
            " hostname",
            "df  -h",
            "ls -la",
            "hostname\n",
            "hostname; sample-secret",
        ] {
            let result = validate(&dir, command, "server-a").unwrap();
            assert_eq!(result["allowed"], false);
            assert!(result["command"].is_null());
            assert!(result["check_id"].is_null());
            assert!(!result.to_string().contains("sample-secret"));
        }
        assert!(validate(&dir, "hostname", "../bad").is_err());
        assert!(validate(&dir, "hostname", "..").is_err());
        let audit = fs::read_to_string(dir.join("operations.jsonl")).unwrap();
        assert!(!audit.contains("sample-secret"));
        assert!(!audit.contains("ls -la"));
        assert_eq!(audit.lines().count(), ALLOWLIST.len() + 6);
    }

    #[test]
    fn records_only_known_receipts_and_reports_each_target_separately() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let receipt = validate(dir, "hostname", "server-a").unwrap();
        assert_eq!(
            report_for(dir, "server-a")["checks"][0]["outcome"],
            "pending"
        );
        validate(dir, "uptime", "server-b").unwrap();
        let first = record(dir, &receipt, Outcome::ObservedSuccess).unwrap();
        let retry = record(dir, &receipt, Outcome::ObservedSuccess).unwrap();
        assert_eq!(first, retry);
        assert!(record(dir, &receipt, Outcome::ObservedFailure).is_err());
        assert!(
            record(
                dir,
                &json!({"check_id": Uuid::new_v4()}),
                Outcome::Unconfirmed
            )
            .is_err()
        );
        let checks = report_for(dir, "server-a");
        assert_eq!(checks["checks"].as_array().unwrap().len(), 1);
        assert_eq!(checks["checks"][0]["outcome"], "observed_success");
        assert_eq!(checks["checks"][0]["check_id"], receipt["check_id"]);
        assert_eq!(
            report_for(dir, "server-b")["checks"][0]["outcome"],
            "pending"
        );
        let audit = fs::read_to_string(dir.join("operations.jsonl")).unwrap();
        assert_eq!(audit.lines().count(), 3);
    }

    #[test]
    fn audit_fails_closed_when_damaged_or_full() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join("operations.jsonl");
        let malformed = b"{\"event\":\"check\"}\n";
        fs::write(&path, malformed).unwrap();
        assert!(validate(dir, "hostname", "server-a").is_err());
        assert_eq!(fs::read(&path).unwrap(), malformed);

        let receipt = Uuid::new_v4();
        let when = now().unwrap();
        let checked = Event::Check {
            checked_at: when.clone(),
            target_label: "server-a".into(),
            verdict: Decision::Allowed {
                check_id: receipt,
                command: "hostname".into(),
            },
        };
        let recorded = Event::Record {
            check_id: receipt,
            recorded_at: when,
            outcome: Outcome::ObservedSuccess,
        };
        let record_bytes = serde_json::to_vec(&recorded).unwrap().len() + 1;
        assert!(record_bytes <= OUTCOME_RESERVE_BYTES);
        let mut audit = Audit::default();
        audit.apply(checked).unwrap();
        audit
            .bytes
            .resize(MAX_AUDIT_BYTES - OUTCOME_RESERVE_BYTES, b'x');
        audit.append(dir, &path, recorded).unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().len() as usize,
            MAX_AUDIT_BYTES - OUTCOME_RESERVE_BYTES + record_bytes
        );
    }

    #[test]
    fn concurrent_calls_do_not_lose_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..6)
                .map(|_| scope.spawn(|| validate(dir, "hostname", "server-a").unwrap()))
                .collect();
            for worker in workers {
                assert_eq!(worker.join().unwrap()["allowed"], true);
            }
        });
        assert_eq!(
            report_for(dir, "server-a")["checks"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
    }
}
