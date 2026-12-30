// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::voltron::trust;
use rusqlite::{params, Connection, Row};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TechniqueState {
    Queued,
    Dispatched,
    Running,
    CleanupPending,
    CleanupComplete,
    Done,
    Aborted,
    Failed,
}

impl TechniqueState {
    pub fn to_string(&self) -> &'static str {
        match self {
            TechniqueState::Queued => "QUEUED",
            TechniqueState::Dispatched => "DISPATCHED",
            TechniqueState::Running => "RUNNING",
            TechniqueState::CleanupPending => "CLEANUP_PENDING",
            TechniqueState::CleanupComplete => "CLEANUP_COMPLETE",
            TechniqueState::Done => "DONE",
            TechniqueState::Aborted => "ABORTED",
            TechniqueState::Failed => "FAILED",
        }
    }

    fn from_string(s: &str) -> Result<Self, JournalError> {
        match s {
            "QUEUED" => Ok(TechniqueState::Queued),
            "DISPATCHED" => Ok(TechniqueState::Dispatched),
            "RUNNING" => Ok(TechniqueState::Running),
            "CLEANUP_PENDING" => Ok(TechniqueState::CleanupPending),
            "CLEANUP_COMPLETE" => Ok(TechniqueState::CleanupComplete),
            "DONE" => Ok(TechniqueState::Done),
            "ABORTED" => Ok(TechniqueState::Aborted),
            "FAILED" => Ok(TechniqueState::Failed),
            _ => Err(JournalError::InvalidState(s.to_string())),
        }
    }

    pub fn can_transition_to(&self, new_state: &TechniqueState) -> bool {
        match (self, new_state) {
            // Normal progression (full lifecycle for complex techniques with artifacts)
            (TechniqueState::Queued, TechniqueState::Dispatched) => true,
            (TechniqueState::Dispatched, TechniqueState::Running) => true,
            (TechniqueState::Running, TechniqueState::CleanupPending) => true,
            (TechniqueState::CleanupPending, TechniqueState::CleanupComplete) => true,
            (TechniqueState::CleanupComplete, TechniqueState::Done) => true,

            // Direct completion paths (simple techniques without cleanup requirements)
            (TechniqueState::Queued, TechniqueState::Done) => true,
            (TechniqueState::Dispatched, TechniqueState::Done) => true,
            (TechniqueState::Running, TechniqueState::Done) => true,
            (TechniqueState::CleanupPending, TechniqueState::Done) => true,

            // Idempotent terminal state transitions (for multi-role techniques)
            // Both attacker and victim may report completion independently
            (TechniqueState::Done, TechniqueState::Done) => true,
            (TechniqueState::Failed, TechniqueState::Failed) => true,
            (TechniqueState::Aborted, TechniqueState::Aborted) => true,

            // Cross-terminal transitions for multi-role completion races
            // ABORTED→DONE: Client completes before processing abort (rare race)
            (TechniqueState::Aborted, TechniqueState::Done) => true,

            // DONE→FAILED: Temporary workaround for multi-role techniques
            // First role reports SUCCESS (journal→DONE), second role reports FAILED (journal→FAILED)
            // TODO: Replace with proper role-based completion tracking that only marks DONE when both roles succeed
            (TechniqueState::Done, TechniqueState::Failed) => true,

            // Failure paths - allow failures from any active state
            (TechniqueState::Queued, TechniqueState::Failed) => true,
            (TechniqueState::Dispatched, TechniqueState::Failed) => true,
            (TechniqueState::Running, TechniqueState::Failed) => true,
            (TechniqueState::CleanupPending, TechniqueState::Failed) => true,

            // Abort paths - allow operator-initiated abort from any non-terminal state
            (TechniqueState::Queued, TechniqueState::Aborted) => true,
            (TechniqueState::Dispatched, TechniqueState::Aborted) => true,
            (TechniqueState::Running, TechniqueState::Aborted) => true,
            (TechniqueState::CleanupPending, TechniqueState::Aborted) => true,

            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueRecord {
    pub id: String,
    pub technique: String,
    pub state: TechniqueState,
    pub attacker: Option<String>,
    pub victim: Option<String>,
    pub started_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub artifacts: Vec<String>,
    pub error: Option<String>,
    pub group_id: Option<String>,
    /// Each role's result as it reported it (JSON: status, error,
    /// telemetry -- the evidence), kept whatever the endpoints clean up.
    #[serde(default)]
    pub attacker_result: Option<String>,
    #[serde(default)]
    pub victim_result: Option<String>,
    /// A peer-to-peer dispatch's verdict: "FLOW PROVEN" or "NOT PROVEN", and why.
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub verdict_reason: Option<String>,
    #[serde(default)]
    pub created_at: Option<i64>,
    /// Where the attacker's traffic goes: "sinkhole", "peer <victim>", ...
    /// (`flow::target_of`).
    #[serde(default)]
    pub target: Option<String>,
    /// A peer-to-peer dispatch as the hive follows it (`flow::IcsDispatch`,
    /// JSON), so a restarted hive can follow it on.
    #[serde(default)]
    pub dispatch: Option<String>,
    /// The end ("attacker", "victim") the dispatch was settled without: its
    /// result, should it still come, settles the dispatch again.
    #[serde(default)]
    pub lost: Option<String>,
}

/// The most bytes of one role's result kept in the journal.
pub const MAX_RESULT_JSON: usize = 16 * 1024;
/// The most characters of one role's error kept, and of the joined error.
pub const MAX_ROLE_ERROR: usize = 2000;
pub const MAX_ERROR: usize = 2 * MAX_ROLE_ERROR + 32;

/// The columns every query reads, in `row_to_record`'s order.
const COLUMNS: &str = "id, technique, state, attacker, victim, started_at, completed_at, artifacts_json, error, \
                       group_id, attacker_result, victim_result, verdict, verdict_reason, created_at, target, \
                       dispatch, lost";

pub struct TechniqueJournal {
    conn: Connection,
}

impl TechniqueJournal {
    /// Open the journal, created owner-only (0600) when it is new: it holds
    /// both ends' evidence (SQLite's own files beside it take its mode).
    /// One that another user could have planted or can change is refused
    /// (`trust::journal`): a hive sends what it holds to the clients.
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, JournalError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let path = trust::journal(path.as_ref()).map_err(JournalError::Untrusted)?;
        let failed = |e: std::io::Error| JournalError::Database(format!("{}: {e}", path.display()));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(failed)?;
        // One that 1.9.0 made (0644) is made so as well; a group its owner
        // lets read it keeps that.
        let mode = file.metadata().map_err(failed)?.mode();
        if mode & 0o027 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
        }
        drop(file);
        let conn = Connection::open(&path).map_err(|e| JournalError::Database(e.to_string()))?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS technique_journal (
                id TEXT PRIMARY KEY,
                technique TEXT NOT NULL,
                state TEXT NOT NULL,
                attacker TEXT,
                victim TEXT,
                started_at INTEGER,
                completed_at INTEGER,
                artifacts_json TEXT NOT NULL,
                error TEXT,
                group_id TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )",
            [],
        )
        .map_err(|e| JournalError::Database(e.to_string()))?;

        // Columns a journal made before the ICS device role lacks.
        let present: Vec<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(technique_journal)")
                .map_err(|e| JournalError::Database(e.to_string()))?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| JournalError::Database(e.to_string()))?
                .filter_map(|r| r.ok())
                .collect();
            names
        };
        for column in ["attacker_result", "victim_result", "verdict", "verdict_reason", "target", "dispatch", "lost"] {
            if !present.iter().any(|c| c == column) {
                conn.execute(&format!("ALTER TABLE technique_journal ADD COLUMN {column} TEXT"), [])
                    .map_err(|e| JournalError::Database(e.to_string()))?;
            }
        }

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_state ON technique_journal(state)",
            [],
        )
        .map_err(|e| JournalError::Database(e.to_string()))?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_created_at ON technique_journal(created_at DESC)",
            [],
        )
        .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(TechniqueJournal { conn })
    }

    #[allow(dead_code)]
    pub fn create_record(&mut self, record: &TechniqueRecord) -> Result<(), JournalError> {
        let now = chrono::Utc::now().timestamp();
        let artifacts_json = serde_json::to_string(&record.artifacts)?;

        self.conn
            .execute(
                "INSERT INTO technique_journal 
                (id, technique, state, attacker, victim, started_at, completed_at, 
                 artifacts_json, error, group_id, created_at, updated_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    record.id,
                    record.technique,
                    record.state.to_string(),
                    record.attacker,
                    record.victim,
                    record.started_at,
                    record.completed_at,
                    artifacts_json,
                    record.error,
                    record.group_id,
                    now,
                    now,
                ],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(())
    }

    #[allow(dead_code)]
    pub fn add_technique(
        &mut self,
        id: &str,
        technique: &str,
        group_id: Option<&str>,
    ) -> Result<(), JournalError> {
        self.add_dispatch(id, technique, group_id, None, None)
    }

    /// A new dispatch, with the hostnames of its attacker and victim.
    pub fn add_dispatch(
        &mut self,
        id: &str,
        technique: &str,
        group_id: Option<&str>,
        attacker: Option<&str>,
        victim: Option<&str>,
    ) -> Result<(), JournalError> {
        let record = TechniqueRecord {
            id: id.to_string(),
            technique: technique.to_string(),
            state: TechniqueState::Queued,
            attacker: attacker.map(str::to_string),
            victim: victim.map(str::to_string),
            started_at: Some(chrono::Utc::now().timestamp()),
            completed_at: None,
            artifacts: Vec::new(),
            error: None,
            group_id: group_id.map(|s| s.to_string()),
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        self.create_record(&record)
    }

    /// What `f` writes, in one commit: all of it, or, on an error, nothing.
    pub fn in_one_commit<R>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<R, JournalError>,
    ) -> Result<R, JournalError> {
        let failed = |e: rusqlite::Error| JournalError::Database(e.to_string());
        self.conn.execute_batch("BEGIN").map_err(failed)?;
        let done = f(self).and_then(|r| self.conn.execute_batch("COMMIT").map_err(failed).map(|()| r));
        if done.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
        done
    }

    /// One role's result (`role`: "attacker" or "victim"), as JSON cut to
    /// MAX_RESULT_JSON, and its error added to the record's ("attacker: ..;
    /// victim: ..", at most MAX_ERROR characters).  Each role reports once:
    /// the first result is kept and a later one is not recorded (false) --
    /// a resent result, or an abort's after the real one.
    pub fn record_role_result(
        &mut self,
        id: &str,
        role: &str,
        result: &serde_json::Value,
        error: Option<&str>,
    ) -> Result<bool, JournalError> {
        let column = match role {
            "attacker" => "attacker_result",
            "victim" => "victim_result",
            other => return Err(JournalError::InvalidState(format!("role {other}"))),
        };
        let mut json = serde_json::to_string(result)?;
        if json.len() > MAX_RESULT_JSON {
            let head: String = json.chars().take(1024).collect();
            json = serde_json::to_string(&serde_json::json!({
                "truncated": true, "bytes": json.len(), "head": head, "status": result["status"],
            }))?;
        }
        let now = chrono::Utc::now().timestamp();
        let changed = self
            .conn
            .execute(
                &format!(
                    "UPDATE technique_journal SET {column} = ?1, updated_at = ?2 WHERE id = ?3 AND {column} IS NULL"
                ),
                params![json, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;
        if changed == 0 {
            return Ok(false);
        }
        if let Some(e) = error {
            let current = self.get_record(id)?.and_then(|r| r.error);
            let e: String = e.chars().take(MAX_ROLE_ERROR).collect();
            let joined = match current {
                Some(c) if !c.is_empty() => format!("{c}; {role}: {e}"),
                _ => format!("{role}: {e}"),
            };
            let joined: String = joined.chars().take(MAX_ERROR).collect();
            self.update_error(id, &joined)?;
        }
        Ok(true)
    }

    /// Where the dispatch's traffic goes.
    pub fn set_target(&mut self, id: &str, target: &str) -> Result<(), JournalError> {
        self.set(id, "target", target)
    }

    /// A peer-to-peer dispatch as the hive follows it, as JSON.
    pub fn set_dispatch(&mut self, id: &str, dispatch: &str) -> Result<(), JournalError> {
        self.set(id, "dispatch", dispatch)
    }

    fn set(&mut self, id: &str, column: &'static str, value: &str) -> Result<(), JournalError> {
        let now = chrono::Utc::now().timestamp();
        self.conn
            .execute(
                &format!("UPDATE technique_journal SET {column} = ?1, updated_at = ?2 WHERE id = ?3"),
                params![value, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;
        Ok(())
    }

    /// A peer-to-peer dispatch's verdict (`verdict` is its label: "FLOW
    /// PROVEN", "FLOW PROVEN ON FALLBACK PORT", "NOT PROVEN") and the state
    /// it means, written together so the two never disagree.  `lost`: the
    /// end it was given without.
    pub fn settle_verdict(
        &mut self,
        id: &str,
        verdict: &str,
        state: TechniqueState,
        reason: &str,
        lost: Option<&str>,
    ) -> Result<(), JournalError> {
        let now = chrono::Utc::now().timestamp();
        let reason: String = reason.chars().take(4000).collect();
        self.conn
            .execute(
                "UPDATE technique_journal SET verdict = ?1, verdict_reason = ?2, state = ?3, lost = ?4, \
                 completed_at = ?5, updated_at = ?5 WHERE id = ?6",
                params![verdict, reason, state.to_string(), lost, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;
        Ok(())
    }

    /// The outcome of a dispatch with no victim: its state and, unless it
    /// went well, why.  `lost`: as in `settle_verdict`.
    pub fn settle_run(
        &mut self,
        id: &str,
        state: TechniqueState,
        why: Option<&str>,
        lost: Option<&str>,
    ) -> Result<(), JournalError> {
        let now = chrono::Utc::now().timestamp();
        let why: Option<String> = why.map(|w| w.chars().take(MAX_ERROR).collect());
        self.conn
            .execute(
                "UPDATE technique_journal SET state = ?1, error = ?2, lost = ?3, completed_at = ?4, updated_at = ?4 \
                 WHERE id = ?5",
                params![state.to_string(), why, lost, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;
        Ok(())
    }

    /// Every dispatch that has no outcome yet, oldest first.
    pub fn unfinished(&self) -> Result<Vec<TechniqueRecord>, JournalError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM technique_journal \
                 WHERE state IN ('QUEUED', 'DISPATCHED', 'RUNNING', 'CLEANUP_PENDING') ORDER BY created_at ASC, rowid ASC"
            ))
            .map_err(|e| JournalError::Database(e.to_string()))?;
        let records = stmt
            .query_map([], |row| self.row_to_record(row))
            .map_err(|e| JournalError::Database(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| JournalError::Database(e.to_string()))?;
        Ok(records)
    }

    pub fn update_state(
        &mut self,
        id: &str,
        new_state: TechniqueState,
    ) -> Result<(), JournalError> {
        let current = self
            .get_record(id)?
            .ok_or_else(|| JournalError::RecordNotFound(id.to_string()))?;

        if !current.state.can_transition_to(&new_state) {
            return Err(JournalError::InvalidStateTransition {
                from: current.state.to_string().to_string(),
                to: new_state.to_string().to_string(),
            });
        }

        let now = chrono::Utc::now().timestamp();
        let mut completed_at = current.completed_at;

        if new_state == TechniqueState::Done
            || new_state == TechniqueState::Aborted
            || new_state == TechniqueState::Failed
        {
            completed_at = Some(now);
        }

        self.conn
            .execute(
                "UPDATE technique_journal 
                 SET state = ?1, completed_at = ?2, updated_at = ?3 
                 WHERE id = ?4",
                params![new_state.to_string(), completed_at, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(())
    }

    #[allow(dead_code)]
    pub fn update_error(&mut self, id: &str, error: &str) -> Result<(), JournalError> {
        let now = chrono::Utc::now().timestamp();

        self.conn
            .execute(
                "UPDATE technique_journal 
                 SET error = ?1, updated_at = ?2 
                 WHERE id = ?3",
                params![error, now, id],
            )
            .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(())
    }

    pub fn get_record(&self, id: &str) -> Result<Option<TechniqueRecord>, JournalError> {
        let result = self.conn.query_row(
            &format!("SELECT {COLUMNS} FROM technique_journal WHERE id = ?1"),
            params![id],
            |row| self.row_to_record(row),
        );

        match result {
            Ok(record) => Ok(Some(record)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(JournalError::Database(e.to_string())),
        }
    }

    #[allow(dead_code)]
    pub fn get_incomplete_techniques(&self) -> Result<Vec<TechniqueRecord>, JournalError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM technique_journal \
                 WHERE state IN ('RUNNING', 'CLEANUP_PENDING', 'DISPATCHED') ORDER BY created_at ASC"
            ))
            .map_err(|e| JournalError::Database(e.to_string()))?;

        let records = stmt
            .query_map([], |row| self.row_to_record(row))
            .map_err(|e| JournalError::Database(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(records)
    }

    #[allow(dead_code)]
    pub fn get_recent_techniques(
        &self,
        limit: usize,
    ) -> Result<Vec<TechniqueRecord>, JournalError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM technique_journal ORDER BY created_at DESC, rowid DESC LIMIT ?1"
            ))
            .map_err(|e| JournalError::Database(e.to_string()))?;

        let records = stmt
            .query_map(params![limit], |row| self.row_to_record(row))
            .map_err(|e| JournalError::Database(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| JournalError::Database(e.to_string()))?;

        Ok(records)
    }

    fn row_to_record(&self, row: &Row) -> rusqlite::Result<TechniqueRecord> {
        let state_str: String = row.get(2)?;
        let state = TechniqueState::from_string(&state_str).map_err(|_| {
            rusqlite::Error::InvalidColumnType(2, "state".to_string(), rusqlite::types::Type::Text)
        })?;

        let artifacts_json: String = row.get(7)?;
        let artifacts: Vec<String> = serde_json::from_str(&artifacts_json).unwrap_or_default();

        Ok(TechniqueRecord {
            id: row.get(0)?,
            technique: row.get(1)?,
            state,
            attacker: row.get(3)?,
            victim: row.get(4)?,
            started_at: row.get(5)?,
            completed_at: row.get(6)?,
            artifacts,
            error: row.get(8)?,
            group_id: row.get(9).ok(),
            attacker_result: row.get(10).ok(),
            victim_result: row.get(11).ok(),
            verdict: row.get(12).ok(),
            verdict_reason: row.get(13).ok(),
            created_at: row.get(14).ok(),
            target: row.get(15).ok(),
            dispatch: row.get(16).ok(),
            lost: row.get(17).ok(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("{0}")]
    Untrusted(String),
    #[error("Database error: {0}")]
    Database(String),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Record not found: {0}")]
    RecordNotFound(String),
    #[error("Invalid state: {0}")]
    InvalidState(String),
    #[error("Invalid state transition from {from} to {to}")]
    InvalidStateTransition { from: String, to: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_transitions() {
        // Normal progression (full lifecycle for complex techniques)
        assert!(TechniqueState::Queued.can_transition_to(&TechniqueState::Dispatched));
        assert!(TechniqueState::Dispatched.can_transition_to(&TechniqueState::Running));
        assert!(TechniqueState::Running.can_transition_to(&TechniqueState::CleanupPending));
        assert!(TechniqueState::CleanupPending.can_transition_to(&TechniqueState::CleanupComplete));
        assert!(TechniqueState::CleanupComplete.can_transition_to(&TechniqueState::Done));

        // Direct completion paths (simple techniques without cleanup)
        assert!(TechniqueState::Queued.can_transition_to(&TechniqueState::Done));
        assert!(TechniqueState::Dispatched.can_transition_to(&TechniqueState::Done));
        assert!(TechniqueState::Running.can_transition_to(&TechniqueState::Done));
        assert!(TechniqueState::CleanupPending.can_transition_to(&TechniqueState::Done));

        // Invalid transitions
        assert!(!TechniqueState::Queued.can_transition_to(&TechniqueState::Running));
        assert!(!TechniqueState::Done.can_transition_to(&TechniqueState::Running));

        // FAILED from any active state
        assert!(TechniqueState::Queued.can_transition_to(&TechniqueState::Failed));
        assert!(TechniqueState::Dispatched.can_transition_to(&TechniqueState::Failed));
        assert!(TechniqueState::Running.can_transition_to(&TechniqueState::Failed));
        assert!(TechniqueState::CleanupPending.can_transition_to(&TechniqueState::Failed));

        // ABORTED from any active state
        assert!(TechniqueState::Queued.can_transition_to(&TechniqueState::Aborted));
        assert!(TechniqueState::Dispatched.can_transition_to(&TechniqueState::Aborted));
        assert!(TechniqueState::Running.can_transition_to(&TechniqueState::Aborted));
        assert!(TechniqueState::CleanupPending.can_transition_to(&TechniqueState::Aborted));

        // Cross-terminal transitions for multi-role completion races
        assert!(TechniqueState::Aborted.can_transition_to(&TechniqueState::Done));
        assert!(TechniqueState::Done.can_transition_to(&TechniqueState::Failed));

        // Rejected cross-terminal transitions (preserve dispatch failure semantics)
        assert!(!TechniqueState::Failed.can_transition_to(&TechniqueState::Aborted));
        assert!(!TechniqueState::Failed.can_transition_to(&TechniqueState::Done));
        assert!(!TechniqueState::Done.can_transition_to(&TechniqueState::Aborted));
        assert!(!TechniqueState::Aborted.can_transition_to(&TechniqueState::Failed));

        // Cannot transition from terminal states to non-terminal states
        assert!(!TechniqueState::Done.can_transition_to(&TechniqueState::Running));
        assert!(!TechniqueState::Failed.can_transition_to(&TechniqueState::Running));
        assert!(!TechniqueState::Aborted.can_transition_to(&TechniqueState::Running));
    }

    #[test]
    fn a_new_journal_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.db");
        let _journal = TechniqueJournal::new(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // An operator's own mode on an existing one is left alone.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let _journal = TechniqueJournal::new(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        // One everyone can read, as 1.9.0 made it, is not.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _journal = TechniqueJournal::new(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_journal_where_others_can_plant_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let set = |p: &Path, mode| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        let path = dir.path().join("voltron.db");
        set(dir.path(), 0o1777);
        assert!(matches!(TechniqueJournal::new(&path), Err(JournalError::Untrusted(_))));
        assert!(!path.exists(), "made in a directory others can write to");
        set(dir.path(), 0o700);
        // A rollback journal beside it is played back into it.
        std::fs::write(dir.path().join("voltron.db-journal"), b"planted").unwrap();
        set(&dir.path().join("voltron.db-journal"), 0o666);
        let e = TechniqueJournal::new(&path).err().expect("refused").to_string();
        assert!(e.contains("voltron.db-journal") && !path.exists(), "{e}");
    }

    #[test]
    fn a_result_and_the_outcome_it_gives_are_one_commit() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();
        journal.add_dispatch("t", "T1082", None, Some("a"), None).unwrap();
        let result = serde_json::json!({"status": "Success"});
        let e = journal.in_one_commit(|j| {
            assert!(j.record_role_result("t", "attacker", &result, None)?);
            Err::<(), _>(JournalError::InvalidState("the second failed".into()))
        });
        assert!(e.is_err());
        assert!(journal.get_record("t").unwrap().unwrap().attacker_result.is_none(), "half of it was kept");
        journal
            .in_one_commit(|j| {
                j.record_role_result("t", "attacker", &result, None)?;
                j.settle_run("t", TechniqueState::Done, None, None)
            })
            .unwrap();
        drop(journal);
        let r = TechniqueJournal::new(tmp.path()).unwrap().get_record("t").unwrap().unwrap();
        assert!(r.attacker_result.is_some() && r.state == TechniqueState::Done, "{r:?}");
    }

    /// A journal's place: a file name in a directory of its own.
    struct Scratch {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("journal.db");
            Scratch { _dir: dir, path }
        }
        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[test]
    fn test_create_journal() {
        let tmp = Scratch::new();
        let journal = TechniqueJournal::new(tmp.path()).unwrap();
        assert!(journal.conn.is_autocommit());
    }

    #[test]
    fn test_create_and_get_record() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        let record = TechniqueRecord {
            id: "test-123".to_string(),
            technique: "T1021.005".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record).unwrap();

        let retrieved = journal.get_record("test-123").unwrap().unwrap();
        assert_eq!(retrieved.id, "test-123");
        assert_eq!(retrieved.technique, "T1021.005");
        assert_eq!(retrieved.state, TechniqueState::Queued);
        assert_eq!(retrieved.attacker, Some("attacker1".to_string()));
    }

    #[test]
    fn test_update_state() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        let record = TechniqueRecord {
            id: "test-456".to_string(),
            technique: "T1021.005".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record).unwrap();

        journal
            .update_state("test-456", TechniqueState::Dispatched)
            .unwrap();
        let updated = journal.get_record("test-456").unwrap().unwrap();
        assert_eq!(updated.state, TechniqueState::Dispatched);

        journal
            .update_state("test-456", TechniqueState::Running)
            .unwrap();
        journal
            .update_state("test-456", TechniqueState::CleanupPending)
            .unwrap();
        journal
            .update_state("test-456", TechniqueState::CleanupComplete)
            .unwrap();
        journal
            .update_state("test-456", TechniqueState::Done)
            .unwrap();

        let final_record = journal.get_record("test-456").unwrap().unwrap();
        assert_eq!(final_record.state, TechniqueState::Done);
        assert!(final_record.completed_at.is_some());
    }

    #[test]
    fn test_invalid_state_transition() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        let record = TechniqueRecord {
            id: "test-789".to_string(),
            technique: "T1021.005".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record).unwrap();

        // Invalid: Queued -> Running (must go through Dispatched)
        let result = journal.update_state("test-789", TechniqueState::Running);
        assert!(result.is_err());
        match result {
            Err(JournalError::InvalidStateTransition { .. }) => {}
            _ => panic!("Expected InvalidStateTransition error"),
        }

        // Invalid: Queued -> CleanupPending (must go through Dispatched and Running)
        let result2 = journal.update_state("test-789", TechniqueState::CleanupPending);
        assert!(result2.is_err());
        match result2 {
            Err(JournalError::InvalidStateTransition { from, to }) => {
                assert_eq!(from, "QUEUED");
                assert_eq!(to, "CLEANUP_PENDING");
            }
            _ => panic!("Expected InvalidStateTransition error"),
        }
    }

    #[test]
    fn test_idempotent_terminal_states() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        // Test DONE -> DONE (multi-role techniques where both attacker and victim report completion)
        let record1 = TechniqueRecord {
            id: "test-done-done".to_string(),
            technique: "T1021.004-PROTO".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record1).unwrap();
        journal
            .update_state("test-done-done", TechniqueState::Done)
            .unwrap();

        // Second DONE transition should succeed (idempotent)
        journal
            .update_state("test-done-done", TechniqueState::Done)
            .unwrap();

        let final_record = journal.get_record("test-done-done").unwrap().unwrap();
        assert_eq!(final_record.state, TechniqueState::Done);

        // Test FAILED -> FAILED (idempotent)
        let record2 = TechniqueRecord {
            id: "test-failed-failed".to_string(),
            technique: "T1021.005-PROTO".to_string(),
            state: TechniqueState::Running,
            attacker: Some("attacker2".to_string()),
            victim: Some("victim2".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record2).unwrap();
        journal
            .update_state("test-failed-failed", TechniqueState::Failed)
            .unwrap();

        // Second FAILED transition should succeed (idempotent)
        journal
            .update_state("test-failed-failed", TechniqueState::Failed)
            .unwrap();

        let final_record2 = journal.get_record("test-failed-failed").unwrap().unwrap();
        assert_eq!(final_record2.state, TechniqueState::Failed);
    }

    #[test]
    fn test_cross_terminal_transitions() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        // Test ABORTED -> DONE (client completes before processing abort)
        // Scenario: Server sends abort, but client finishes successfully before receiving it
        let record1 = TechniqueRecord {
            id: "test-aborted-done".to_string(),
            technique: "T1021.004-PROTO".to_string(),
            state: TechniqueState::Running,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record1).unwrap();
        journal
            .update_state("test-aborted-done", TechniqueState::Aborted)
            .unwrap();
        journal
            .update_state("test-aborted-done", TechniqueState::Done)
            .unwrap();

        let final_record1 = journal.get_record("test-aborted-done").unwrap().unwrap();
        assert_eq!(final_record1.state, TechniqueState::Done);

        // Test DONE -> FAILED (multi-role techniques where one role fails)
        // Scenario: Attacker reports SUCCESS (journal→DONE), then victim reports FAILED
        let record2 = TechniqueRecord {
            id: "test-done-failed".to_string(),
            technique: "T1021.005-PROTO".to_string(),
            state: TechniqueState::Running,
            attacker: Some("attacker2".to_string()),
            victim: Some("victim2".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record2).unwrap();
        journal
            .update_state("test-done-failed", TechniqueState::Done)
            .unwrap();
        journal
            .update_state("test-done-failed", TechniqueState::Failed)
            .unwrap();

        let final_record2 = journal.get_record("test-done-failed").unwrap().unwrap();
        assert_eq!(final_record2.state, TechniqueState::Failed);

        // Test rejected cross-terminal transitions that preserve dispatch failure semantics

        // FAILED -> ABORTED should be rejected (dispatch failure stays failed)
        let record3 = TechniqueRecord {
            id: "test-failed-aborted-rejected".to_string(),
            technique: "T1021.005-PROTO".to_string(),
            state: TechniqueState::Dispatched,
            attacker: Some("attacker3".to_string()),
            victim: Some("victim3".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record3).unwrap();
        journal
            .update_state("test-failed-aborted-rejected", TechniqueState::Failed)
            .unwrap();

        let result = journal.update_state("test-failed-aborted-rejected", TechniqueState::Aborted);
        assert!(result.is_err());
        match result {
            Err(JournalError::InvalidStateTransition { from, to }) => {
                assert_eq!(from, "FAILED");
                assert_eq!(to, "ABORTED");
            }
            _ => panic!("Expected InvalidStateTransition error"),
        }

        // FAILED -> DONE should be rejected (dispatch failure stays failed)
        let record4 = TechniqueRecord {
            id: "test-failed-done-rejected".to_string(),
            technique: "T1021.004-PROTO".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker4".to_string()),
            victim: Some("victim4".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record4).unwrap();
        journal
            .update_state("test-failed-done-rejected", TechniqueState::Failed)
            .unwrap();

        let result2 = journal.update_state("test-failed-done-rejected", TechniqueState::Done);
        assert!(result2.is_err());
        match result2 {
            Err(JournalError::InvalidStateTransition { from, to }) => {
                assert_eq!(from, "FAILED");
                assert_eq!(to, "DONE");
            }
            _ => panic!("Expected InvalidStateTransition error"),
        }
    }

    #[test]
    fn test_early_failure_transitions() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        // Test QUEUED -> FAILED (early validation failure)
        let record1 = TechniqueRecord {
            id: "test-queued-fail".to_string(),
            technique: "T1021.005-PROTO".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker1".to_string()),
            victim: Some("victim1".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record1).unwrap();
        journal
            .update_state("test-queued-fail", TechniqueState::Failed)
            .unwrap();

        let updated = journal.get_record("test-queued-fail").unwrap().unwrap();
        assert_eq!(updated.state, TechniqueState::Failed);

        // Test DISPATCHED -> FAILED (early setup failure before execution)
        let record2 = TechniqueRecord {
            id: "test-dispatched-fail".to_string(),
            technique: "T1021.004-PROTO".to_string(),
            state: TechniqueState::Queued,
            attacker: Some("attacker2".to_string()),
            victim: Some("victim2".to_string()),
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record2).unwrap();
        journal
            .update_state("test-dispatched-fail", TechniqueState::Dispatched)
            .unwrap();
        journal
            .update_state("test-dispatched-fail", TechniqueState::Failed)
            .unwrap();

        let updated2 = journal.get_record("test-dispatched-fail").unwrap().unwrap();
        assert_eq!(updated2.state, TechniqueState::Failed);
    }

    #[test]
    fn test_get_incomplete_techniques() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        let record1 = TechniqueRecord {
            id: "test-running".to_string(),
            technique: "T1021.005".to_string(),
            state: TechniqueState::Running,
            attacker: None,
            victim: None,
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        let record2 = TechniqueRecord {
            id: "test-done".to_string(),
            technique: "T1053.003".to_string(),
            state: TechniqueState::Done,
            attacker: None,
            victim: None,
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        let record3 = TechniqueRecord {
            id: "test-cleanup".to_string(),
            technique: "T1036.003".to_string(),
            state: TechniqueState::CleanupPending,
            attacker: None,
            victim: None,
            started_at: None,
            completed_at: None,
            artifacts: vec![],
            error: None,
            group_id: None,
            attacker_result: None,
            victim_result: None,
            verdict: None,
            verdict_reason: None,
            created_at: None,
            target: None,
            dispatch: None,
            lost: None,
        };

        journal.create_record(&record1).unwrap();
        journal.create_record(&record2).unwrap();
        journal.create_record(&record3).unwrap();

        let incomplete = journal.get_incomplete_techniques().unwrap();
        assert_eq!(incomplete.len(), 2);
        assert!(incomplete.iter().any(|r| r.id == "test-running"));
        assert!(incomplete.iter().any(|r| r.id == "test-cleanup"));
    }

    #[test]
    fn per_role_results_errors_and_the_verdict_are_kept() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();
        journal
            .add_dispatch("ics-1", "T0858-S7", Some("g"), Some("eng-host"), Some("plc-sim"))
            .unwrap();
        let victim = serde_json::json!({"status": "Success", "telemetry": {"role": "victim", "device": {"requests": 9}}});
        journal.record_role_result("ics-1", "victim", &victim, None).unwrap();
        let attacker = serde_json::json!({"status": "Failed", "error": "ICS traffic refused: ..."});
        journal
            .record_role_result("ics-1", "attacker", &attacker, Some("ICS traffic refused: a literal address"))
            .unwrap();
        journal.settle_verdict("ics-1", "NOT PROVEN", TechniqueState::Failed, "the attacker: ICS traffic refused", None).unwrap();
        let r = journal.get_record("ics-1").unwrap().unwrap();
        assert_eq!((r.attacker.as_deref(), r.victim.as_deref()), (Some("eng-host"), Some("plc-sim")));
        assert_eq!(serde_json::from_str::<serde_json::Value>(r.victim_result.as_deref().unwrap()).unwrap(), victim);
        assert!(r.attacker_result.unwrap().contains("ICS traffic refused"));
        assert_eq!(r.error.as_deref(), Some("attacker: ICS traffic refused: a literal address"));
        assert_eq!(r.verdict.as_deref(), Some("NOT PROVEN"));
        assert_eq!(r.verdict_reason.as_deref(), Some("the attacker: ICS traffic refused"));
        assert_eq!(r.group_id.as_deref(), Some("g"));
        // Each role reports once: a second result (resent, or an abort's
        // after the real one) changes neither the result nor the error.
        let again = serde_json::json!({"status": "Aborted", "error": "Aborted by server request"});
        for _ in 0..30 {
            assert!(!journal.record_role_result("ics-1", "victim", &again, Some(&"e".repeat(2500))).unwrap());
            assert!(!journal.record_role_result("ics-1", "attacker", &again, Some("Aborted by server request")).unwrap());
        }
        let r = journal.get_record("ics-1").unwrap().unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(r.victim_result.as_deref().unwrap()).unwrap(), victim);
        assert_eq!(r.error.as_deref(), Some("attacker: ICS traffic refused: a literal address"));
        // A result too large for the journal is cut, and so is an error.
        journal.add_dispatch("ics-2", "T0858-S7", None, Some("a"), Some("v")).unwrap();
        let big = serde_json::json!({"telemetry": "x".repeat(MAX_RESULT_JSON * 2)});
        assert!(journal.record_role_result("ics-2", "victim", &big, Some(&"v".repeat(9000))).unwrap());
        assert!(journal.record_role_result("ics-2", "attacker", &big, Some(&"a".repeat(9000))).unwrap());
        let r = journal.get_record("ics-2").unwrap().unwrap();
        let kept = r.victim_result.unwrap();
        assert!(kept.len() < MAX_RESULT_JSON / 4 && kept.contains("\"truncated\":true"), "{}", kept.len());
        let error = r.error.unwrap();
        assert!(error.chars().count() <= MAX_ERROR && error.starts_with("victim: vvv") && error.contains("; attacker: aaa"));
        assert_eq!(journal.get_recent_techniques(1).unwrap()[0].id, "ics-2");
    }

    #[test]
    fn a_journal_from_before_the_device_role_gains_its_columns() {
        let tmp = Scratch::new();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute(
                "CREATE TABLE technique_journal (id TEXT PRIMARY KEY, technique TEXT NOT NULL, state TEXT NOT NULL, \
                 attacker TEXT, victim TEXT, started_at INTEGER, completed_at INTEGER, artifacts_json TEXT NOT NULL, \
                 error TEXT, group_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO technique_journal VALUES ('old', 'T1082', 'DONE', NULL, NULL, NULL, NULL, '[]', NULL, NULL, 1, 1)",
                [],
            )
            .unwrap();
        }
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();
        let old = journal.get_record("old").unwrap().unwrap();
        assert!(old.verdict.is_none() && old.attacker_result.is_none());
        journal.settle_verdict("old", "FLOW PROVEN", TechniqueState::Done, "x", None).unwrap();
        // Opening it again changes nothing.
        drop(journal);
        let journal = TechniqueJournal::new(tmp.path()).unwrap();
        assert_eq!(journal.get_record("old").unwrap().unwrap().verdict.as_deref(), Some("FLOW PROVEN"));
    }

    #[test]
    fn test_get_recent_techniques() {
        let tmp = Scratch::new();
        let mut journal = TechniqueJournal::new(tmp.path()).unwrap();

        for i in 0..10 {
            let record = TechniqueRecord {
                id: format!("test-{}", i),
                technique: "T1021.005".to_string(),
                state: TechniqueState::Done,
                attacker: None,
                victim: None,
                started_at: None,
                completed_at: None,
                artifacts: vec![],
                error: None,
                group_id: None,
                attacker_result: None,
                victim_result: None,
                verdict: None,
                verdict_reason: None,
                created_at: None,
                target: None,
                dispatch: None,
                lost: None,
            };
            journal.create_record(&record).unwrap();
        }

        let recent = journal.get_recent_techniques(5).unwrap();
        assert_eq!(recent.len(), 5);

        let all = journal.get_recent_techniques(100).unwrap();
        assert_eq!(all.len(), 10);

        let limited = journal.get_recent_techniques(3).unwrap();
        assert_eq!(limited.len(), 3);
    }
}
