use super::workspace::Workspace;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use crate::utils::subprocess::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Attempted,
    Executed,
    StagedOnly,
    Unavailable,
    Unsupported,
    Failed,
    Partial,
    Planned,
    Interrupted,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Attempted => "ATTEMPTED",
            Self::Executed => "EXECUTED",
            Self::StagedOnly => "STAGED_ONLY",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unsupported => "UNSUPPORTED",
            Self::Failed => "FAILED",
            Self::Partial => "PARTIAL",
            Self::Planned => "PLANNED",
            Self::Interrupted => "INTERRUPTED",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Phase {
    pub phase: String,
    pub operation: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    pub status: State,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub parent_pid: u32,
    pub child_pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Record {
    pub schema_version: u32,
    pub run_id: String,
    pub technique_id: String,
    pub technique_name: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub parent_pid: u32,
    pub status: State,
    pub filesystem_magic: String,
    pub sensor_telemetry: String,
    pub cortex_alert: String,
    pub cleanup: String,
    pub remaining_artifacts: Vec<String>,
    pub phases: Vec<Phase>,
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

struct Active {
    path: PathBuf,
    groups: Vec<u32>,
}
static ACTIVE: LazyLock<Mutex<HashMap<String, Active>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Called by the existing SIGINT/SIGTERM handler, in ordinary async context.
/// SIGKILL/power loss cannot finalise a record; checkpoints remain attempted.
pub fn interrupt_active() {
    if let Ok(mut active) = ACTIVE.lock() {
        for run in active.values() {
            for pid in &run.groups {
                unsafe {
                    libc::kill(-(*pid as i32), libc::SIGKILL);
                }
            }
            if let Ok(ws) = Workspace::open(&run.path) {
                if let Ok(bytes) = ws.read("evidence.json") {
                    if let Ok(mut record) = serde_json::from_slice::<Record>(&bytes) {
                        record.status = State::Interrupted;
                        record.finished_at = Some(now());
                        record.cleanup = "interrupted; inspect remaining data".into();
                        let _ = ws.save_record(&record);
                    }
                }
            }
        }
        active.clear();
    }
}

pub struct Evidence {
    pub workspace: Workspace,
    pub record: Record,
    finished: bool,
}

impl Evidence {
    pub fn new(workspace: Workspace, id: &str, title: &str) -> io::Result<Self> {
        let record = Record {
            schema_version: 1,
            run_id: workspace.run_id.clone(),
            technique_id: id.into(),
            technique_name: title.into(),
            started_at: now(),
            finished_at: None,
            parent_pid: std::process::id(),
            status: State::Attempted,
            filesystem_magic: format!("0x{:x}", workspace.filesystem),
            sensor_telemetry: "unverified".into(),
            cortex_alert: "unverified".into(),
            cleanup: "pending".into(),
            remaining_artifacts: vec!["owner.json".into(), "evidence.json".into(), "data/".into()],
            phases: Vec::new(),
        };
        workspace.save_record(&record)?;
        ACTIVE
            .lock()
            .map_err(|_| io::Error::other("active-run lock failed"))?
            .insert(
                workspace.run_id.clone(),
                Active {
                    path: workspace.path.clone(),
                    groups: Vec::new(),
                },
            );
        Ok(Self {
            workspace,
            record,
            finished: false,
        })
    }

    pub fn phase(
        &mut self,
        phase: &str,
        operation: &str,
        status: State,
        reason: &str,
    ) -> io::Result<()> {
        let index = self.begin(phase, operation)?;
        self.complete(index, status, reason)
    }

    pub fn begin(&mut self, phase: &str, operation: &str) -> io::Result<usize> {
        self.record.phases.push(Phase {
            phase: phase.into(),
            operation: operation.into(),
            arguments: Vec::new(),
            status: State::Attempted,
            started_at: now(),
            finished_at: None,
            parent_pid: std::process::id(),
            child_pid: None,
            exit_code: None,
            reason: "not yet confirmed".into(),
        });
        self.workspace.save_record(&self.record)?;
        Ok(self.record.phases.len() - 1)
    }

    pub fn complete(&mut self, index: usize, status: State, reason: &str) -> io::Result<()> {
        let phase = self
            .record
            .phases
            .get_mut(index)
            .ok_or_else(|| io::Error::other("unknown phase index"))?;
        phase.status = status;
        phase.reason = reason.into();
        phase.finished_at = Some(now());
        self.workspace.save_record(&self.record)
    }

    /// Commands are fixed by the simulation implementation, never taken from
    /// configuration. Output is discarded and inherited secrets are removed.
    pub async fn command(
        &mut self,
        phase: &str,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> io::Result<()> {
        let index = self.begin(phase, program)?;
        self.record.phases[index].arguments = args.iter().map(|a| (*a).into()).collect();
        self.workspace.save_record(&self.record)?;
        let data = self.workspace.data_dir()?;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("LC_ALL", "C")
            .current_dir(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                data.as_raw_fd()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true);
        let outcome = match cmd.spawn() {
            Ok(mut child) => {
                let pid = child
                    .id()
                    .ok_or_else(|| io::Error::other("missing child PID"))?;
                let _group = GroupGuard::new(&self.workspace.run_id, pid);
                self.record.phases[index].child_pid = Some(pid);
                self.record.phases[index].reason = "spawned; awaiting exit".into();
                self.workspace.save_record(&self.record)?;
                match tokio::time::timeout(timeout, child.wait()).await {
                    Ok(Ok(exit)) => (
                        if exit.success() {
                            State::Executed
                        } else {
                            State::Failed
                        },
                        exit.code(),
                        if exit.success() {
                            "exit zero; sensor receipt and alerts unverified"
                        } else {
                            "nonzero or signalled exit"
                        },
                    ),
                    Ok(Err(_)) => (State::Failed, None, "could not wait for child"),
                    Err(_) => {
                        unsafe {
                            libc::kill(-(pid as i32), libc::SIGKILL);
                        }
                        let _ = child.wait().await;
                        (
                            State::Failed,
                            None,
                            "timeout; session process group terminated",
                        )
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (
                State::Unavailable,
                None,
                "executable unavailable; no successful process start",
            ),
            Err(_) => (State::Failed, None, "spawn refused or failed"),
        };
        let p = &mut self.record.phases[index];
        p.status = outcome.0;
        p.exit_code = outcome.1;
        p.reason = outcome.2.into();
        p.finished_at = Some(now());
        self.workspace.save_record(&self.record)
    }

    pub fn finish(&mut self, staging: bool, retained: bool) -> io::Result<State> {
        let state = aggregate(&self.record.phases, staging);
        self.record.status = state;
        self.record.finished_at = Some(now());
        if retained {
            self.record.cleanup = "retained_by_request".into();
        }
        self.workspace.save_record(&self.record)?;
        self.finished = true;
        if let Ok(mut active) = ACTIVE.lock() {
            active.remove(&self.workspace.run_id);
        }
        Ok(state)
    }
}

pub fn aggregate(phases: &[Phase], staging: bool) -> State {
    let completed = phases
        .iter()
        .any(|p| matches!(p.status, State::Executed | State::StagedOnly));
    let problem = phases.iter().any(|p| {
        matches!(
            p.status,
            State::Failed | State::Unavailable | State::Attempted | State::Partial
        )
    });
    if problem {
        if completed {
            State::Partial
        } else if phases.iter().any(|p| p.status == State::Failed) {
            State::Failed
        } else {
            State::Unavailable
        }
    } else if staging && completed {
        State::StagedOnly
    } else if phases.iter().any(|p| p.status == State::Executed) {
        State::Executed
    } else {
        State::Unsupported
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        if !self.finished {
            self.record.status = State::Interrupted;
            self.record.finished_at = Some(now());
            self.record.cleanup = "incomplete; data retained for inspection".into();
            let _ = self.workspace.save_record(&self.record);
            if let Ok(mut active) = ACTIVE.lock() {
                active.remove(&self.workspace.run_id);
            }
        }
    }
}

struct GroupGuard {
    id: String,
    pid: u32,
}
impl GroupGuard {
    fn new(id: &str, pid: u32) -> Self {
        if let Ok(mut active) = ACTIVE.lock() {
            if let Some(run) = active.get_mut(id) {
                run.groups.push(pid);
            }
        }
        Self { id: id.into(), pid }
    }
}
impl Drop for GroupGuard {
    fn drop(&mut self) {
        // Also kill descendants left by a child which already exited.
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
        }
        if let Ok(mut active) = ACTIVE.lock() {
            if let Some(run) = active.get_mut(&self.id) {
                run.groups.retain(|p| *p != self.pid);
            }
        }
    }
}

pub fn cleanup(artifacts: &[String]) -> Result<(), String> {
    for root in artifacts {
        let ws = Workspace::open(std::path::Path::new(root))
            .map_err(|e| format!("Cleanup refused for {root}: {e}"))?;
        let mut record: Record =
            serde_json::from_slice(&ws.read("evidence.json").map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let result = ws.cleanup_data();
        match &result {
            Ok(()) => {
                record.cleanup = "completed; evidence retained".into();
                record.remaining_artifacts = vec!["owner.json".into(), "evidence.json".into()];
            }
            Err(_) => {
                record.cleanup = "failed; inspect remaining data".into();
                record.remaining_artifacts = vec![
                    "owner.json".into(),
                    "evidence.json".into(),
                    "data/ (possibly partial)".into(),
                ];
            }
        }
        ws.save_record(&record).map_err(|e| e.to_string())?;
        result
            .map_err(|e| format!("Cleanup incomplete for {root}: {e}; evidence.json retained"))?;
    }
    Ok(())
}
