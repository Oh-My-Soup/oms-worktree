//! Live session `/wt` worktree switching state and fingerprint-guarded exit policy planner.
//!
//! Mirrors the `/wt` session relocation and exit-policy flow while staying strictly instance-scoped
//! (zero process-global state `CS-21`, never mutating process `current_dir` `CS-20`).

mod command;

use std::path::{Path, PathBuf};

use oms_contracts::{ContentDigest, SessionId};
use oms_platform_user::canonicalize;
use oms_sdk::sanitize_terminal_text;
use serde::{Deserialize, Serialize};

pub use self::command::WorktreeCommand;
use crate::{
    error::WorktreeError,
    git::os_args,
    manager::{AddWorktreeRequest, RemoveWorktreeRequest, WorktreeManager, WorktreeStatus},
    types::{
        BranchName, CommitSha, MaterializedStrategy, WorktreeExitAction, WorktreeExitPolicy,
        WorktreeId, WorktreeStrategy,
    },
};

/// Maximum number of worktrees tracked by a single live session (`CS-37`).
pub const MAX_SESSION_WORKTREES: usize = 64;

/// Provenance of a worktree created by a live session via `/wt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWorktreeRecord {
    /// Owning OMS session identifier (`CS-27`).
    pub session_id: SessionId,
    /// Managed worktree identifier.
    pub worktree_id: WorktreeId,
    /// Canonical working directory path of this worktree.
    pub path: PathBuf,
    /// Branch name created for this session worktree (when Git-backed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
    /// Original source working directory before `/wt` relocated the session.
    pub source_cwd: PathBuf,
    /// Base commit SHA at creation time (when Git-backed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<CommitSha>,
    /// Whether uncommitted source changes were carried over.
    pub kept_changes: bool,
    /// Materialized strategy on disk.
    pub strategy: MaterializedStrategy,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Request to switch a live session into a newly created `/wt` worktree.
#[derive(Debug, Clone)]
pub struct SessionSwitchRequest {
    /// Optional explicit branch name; defaults to UTC `wt/YYYYMMDD-HHMMSS` from the manager's clock.
    pub branch: Option<BranchName>,
    /// Strategy to use (`Auto`, `GitWorktree`, or `ReflinkCopy`).
    pub strategy: WorktreeStrategy,
    /// Carry uncommitted changes from the current source checkout into the new worktree.
    pub keep_changes: bool,
    /// Reset and clean the source checkout after carrying changes into the new worktree.
    pub clean_source: bool,
}

impl Default for SessionSwitchRequest {
    fn default() -> Self {
        Self {
            branch: None,
            strategy: WorktreeStrategy::Auto,
            keep_changes: true,
            clean_source: false,
        }
    }
}

/// Outcome returned when a live session switches to a worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSwitchOutcome {
    /// Active worktree record now tracked by the session.
    pub record: SessionWorktreeRecord,
    /// Whether the source checkout was reset and cleaned after carrying changes.
    pub source_cleaned: bool,
    /// Optional sanitized warning if `clean_source` failed (the worktree itself succeeded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_clean_warning: Option<String>,
    /// Terminal-sanitized one-line summary suitable for TUI/CLI transcript notices.
    pub summary: String,
}

/// Exit evaluation decision for a single session-owned worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeExitDecision {
    /// Session worktree record inspected.
    pub record: SessionWorktreeRecord,
    /// Live status snapshot captured during evaluation.
    pub status: WorktreeStatus,
    /// Recommended exit action under the configured [`WorktreeExitPolicy`].
    pub action: WorktreeExitAction,
    /// Human-readable explanations of what removing this worktree would risk.
    pub risk_reasons: Vec<String>,
}

/// Approved removal plan entry passed to [`SessionWorktreeTracker::execute_exit_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeExitPlanEntry {
    /// Identifier of the owned worktree approved for removal.
    pub worktree_id: WorktreeId,
    /// Fingerprint recorded at decision/prompt time; if present and the worktree changed before
    /// removal runs, the worktree is kept rather than silently destroying new edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_fingerprint: Option<ContentDigest>,
}

/// Report returned by [`SessionWorktreeTracker::execute_exit_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExitCleanupReport {
    /// Worktrees successfully removed.
    pub removed: Vec<WorktreeId>,
    /// Worktrees preserved because their content changed after approval.
    pub kept_due_to_change: Vec<WorktreeId>,
    /// Worktrees that failed removal along with sanitized error messages.
    pub failed: Vec<(WorktreeId, String)>,
    /// `true` if the active session cwd was moved back to `primary_cwd`.
    pub returned_to_primary: bool,
    /// Terminal-sanitized status messages for user display.
    pub messages: Vec<String>,
}

/// Instance-scoped live session `/wt` worktree state machine (`CS-20`, `CS-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWorktreeTracker {
    session_id: SessionId,
    primary_cwd: PathBuf,
    active_cwd: PathBuf,
    active_worktree_id: Option<WorktreeId>,
    owned: Vec<SessionWorktreeRecord>,
}

impl SessionWorktreeTracker {
    /// Initialize a tracker anchored at `primary_cwd` for `session_id`.
    pub fn new(
        session_id: SessionId,
        primary_cwd: impl AsRef<Path>,
    ) -> Result<Self, WorktreeError> {
        let primary = canonicalize(primary_cwd.as_ref()).map_err(|source| WorktreeError::Io {
            operation: "canonicalize session primary_cwd",
            source,
        })?;
        Ok(Self {
            session_id,
            active_cwd: primary.clone(),
            primary_cwd: primary,
            active_worktree_id: None,
            owned: Vec::new(),
        })
    }

    /// Session identifier owning this tracker.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Original primary checkout path before any `/wt` switch.
    pub fn primary_cwd(&self) -> &Path {
        &self.primary_cwd
    }

    /// Currently active working directory for this session.
    pub fn active_cwd(&self) -> &Path {
        &self.active_cwd
    }

    /// Active managed worktree identifier, or `None` when on `primary_cwd`.
    pub fn active_worktree_id(&self) -> Option<&WorktreeId> {
        self.active_worktree_id.as_ref()
    }

    /// Returns `true` when the session is currently switched into a managed worktree.
    pub const fn is_in_worktree(&self) -> bool {
        self.active_worktree_id.is_some()
    }

    /// All worktrees created during this session, oldest first.
    pub fn owned_worktrees(&self) -> &[SessionWorktreeRecord] {
        &self.owned
    }

    /// Create a new managed worktree and switch this session's `active_cwd` into it (`/wt`).
    pub async fn switch_to_new_worktree(
        &mut self,
        manager: &WorktreeManager,
        request: SessionSwitchRequest,
    ) -> Result<SessionSwitchOutcome, WorktreeError> {
        if self.owned.len() >= MAX_SESSION_WORKTREES {
            return Err(WorktreeError::LimitExceeded {
                resource: "session worktrees",
                actual: u64::try_from(self.owned.len().saturating_add(1)).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_SESSION_WORKTREES).unwrap_or(u64::MAX),
            });
        }

        let source_cwd = self.active_cwd.clone();
        let branch = match request.branch {
            Some(branch) => branch,
            None => default_session_branch_name(manager.clock().now_unix_ms())?,
        };

        let mut add_req = AddWorktreeRequest::for_branch(&source_cwd, branch.clone());
        add_req.strategy = request.strategy;
        add_req.keep_changes = request.keep_changes;
        add_req.session_id = Some(self.session_id);

        let wants_clean_source =
            request.clean_source && request.keep_changes && source_cwd.join(".git").exists();
        let carried_state = if wants_clean_source {
            Some(manager.status(&source_cwd, None, None).await?.fingerprint)
        } else {
            None
        };

        let created = manager.add(add_req).await?;

        let (source_cleaned, source_clean_warning) = if let Some(carried_state) = carried_state {
            if matches!(created.strategy, MaterializedStrategy::GitWorktree { .. }) {
                clean_source_checkout(manager, &source_cwd, &carried_state).await
            } else {
                (
                        false,
                        Some(
                            "skipped cleaning source checkout for snapshot copy to preserve excluded files (such as .env)"
                                .to_owned(),
                        ),
                    )
            }
        } else {
            (false, None)
        };

        let (effective_branch, base_commit) = match &created.strategy {
            MaterializedStrategy::GitWorktree {
                branch: wt_branch,
                base_commit,
                ..
            } => (wt_branch.clone(), Some(base_commit.clone())),
            MaterializedStrategy::ReflinkCopy { base_commit, .. } => {
                (Some(branch), base_commit.clone())
            }
        };

        let record = SessionWorktreeRecord {
            session_id: self.session_id,
            worktree_id: created.id.clone(),
            path: created.path.clone(),
            branch: effective_branch,
            source_cwd,
            base_commit,
            kept_changes: created.kept_changes,
            strategy: created.strategy,
            created_at_ms: created.created_at_ms,
        };

        self.active_cwd.clone_from(&record.path);
        self.active_worktree_id = Some(record.worktree_id.clone());
        self.owned.push(record.clone());

        let summary = format_switch_summary(&record, source_cleaned);

        Ok(SessionSwitchOutcome {
            record,
            source_cleaned,
            source_clean_warning,
            summary,
        })
    }

    /// Switch the session's active directory to an already-owned worktree by [`WorktreeId`].
    pub fn switch_to_owned(
        &mut self,
        worktree_id: &WorktreeId,
    ) -> Result<&SessionWorktreeRecord, WorktreeError> {
        let Some(index) = self
            .owned
            .iter()
            .position(|record| &record.worktree_id == worktree_id)
        else {
            return Err(WorktreeError::WorktreeNotFound {
                identifier: worktree_id.to_string(),
            });
        };
        let Some(record) = self.owned.get(index) else {
            return Err(WorktreeError::WorktreeNotFound {
                identifier: worktree_id.to_string(),
            });
        };
        if !record.path.is_dir() {
            return Err(WorktreeError::WorktreeNotFound {
                identifier: format!("{worktree_id} (directory missing on disk)"),
            });
        }
        self.active_cwd.clone_from(&record.path);
        self.active_worktree_id = Some(record.worktree_id.clone());
        Ok(record)
    }

    /// Return the session's active working directory to `primary_cwd` (`/wt back`).
    pub fn return_to_primary(&mut self) -> &Path {
        self.active_cwd.clone_from(&self.primary_cwd);
        self.active_worktree_id = None;
        &self.active_cwd
    }

    /// Evaluate `policy` against all owned worktrees (newest first), returning per-worktree exit
    /// decisions with fingerprints and risk explanations.
    pub async fn evaluate_exit_policy(
        &self,
        manager: &WorktreeManager,
        policy: WorktreeExitPolicy,
    ) -> Result<Vec<WorktreeExitDecision>, WorktreeError> {
        let mut decisions = Vec::with_capacity(self.owned.len());
        for record in self.owned.iter().rev() {
            let status = manager
                .status(
                    &record.path,
                    record.branch.as_ref(),
                    record.base_commit.as_ref(),
                )
                .await?;
            let action =
                decide_worktree_exit(policy, status.dirty, status.moved, status.off_branch);
            let risk_reasons = describe_exit_risks(record, &status);
            decisions.push(WorktreeExitDecision {
                record: record.clone(),
                status,
                action,
                risk_reasons,
            });
        }
        Ok(decisions)
    }

    /// Execute an approved exit-cleanup plan, keeping any worktree whose live fingerprint changed
    /// since approval (preventing silent loss of edits made during shutdown).
    pub async fn execute_exit_plan(
        &mut self,
        manager: &WorktreeManager,
        plan: &[WorktreeExitPlanEntry],
    ) -> Result<ExitCleanupReport, WorktreeError> {
        let mut report = ExitCleanupReport::default();

        for item in plan {
            let Some(record) = self
                .owned
                .iter()
                .find(|entry| entry.worktree_id == item.worktree_id)
                .cloned()
            else {
                continue;
            };

            let live_status = manager
                .status(
                    &record.path,
                    record.branch.as_ref(),
                    record.base_commit.as_ref(),
                )
                .await?;

            if live_status.is_present() {
                if let Some(expected_fp) = &item.approved_fingerprint {
                    if &live_status.fingerprint != expected_fp {
                        report.kept_due_to_change.push(record.worktree_id.clone());
                        report.messages.push(sanitize_terminal_text(&format!(
                            "Kept worktree {}: it changed after exit approval.",
                            record.worktree_id
                        )));
                        continue;
                    }
                }
            }

            if self.active_worktree_id.as_ref() == Some(&record.worktree_id) {
                self.return_to_primary();
                report.returned_to_primary = true;
            }

            let remove_req = RemoveWorktreeRequest {
                id: record.worktree_id.clone(),
                force: true,
                delete_branch: !live_status.moved,
                force_delete_branch: !live_status.moved,
            };

            match manager.remove(remove_req).await {
                Ok(rm_report) => {
                    self.owned
                        .retain(|entry| entry.worktree_id != record.worktree_id);
                    report.removed.push(record.worktree_id.clone());
                    let branch_note = rm_report
                        .kept_branch
                        .as_ref()
                        .map_or_else(String::new, |br| format!(" (branch `{br}` kept)"));
                    report.messages.push(sanitize_terminal_text(&format!(
                        "Removed worktree {}{branch_note}.",
                        record.worktree_id
                    )));
                }
                Err(err) => {
                    let msg = sanitize_terminal_text(&err.to_string());
                    report
                        .failed
                        .push((record.worktree_id.clone(), msg.clone()));
                    report.messages.push(msg);
                }
            }
        }

        Ok(report)
    }
}

/// Map [`WorktreeExitPolicy`] and worktree state to a deterministic [`WorktreeExitAction`].
pub const fn decide_worktree_exit(
    policy: WorktreeExitPolicy,
    dirty: bool,
    moved: bool,
    off_branch: bool,
) -> WorktreeExitAction {
    match policy {
        WorktreeExitPolicy::Keep => WorktreeExitAction::Keep,
        WorktreeExitPolicy::Force => WorktreeExitAction::Remove,
        WorktreeExitPolicy::RemoveClean => {
            if !dirty && !moved && !off_branch {
                WorktreeExitAction::Remove
            } else {
                WorktreeExitAction::Prompt
            }
        }
        WorktreeExitPolicy::Prompt => WorktreeExitAction::Prompt,
    }
}

/// Generate the default `/wt` branch name (`wt/YYYYMMDD-HHMMSS` UTC) deterministically from Unix
/// milliseconds (`CS-20`).
pub fn default_session_branch_name(now_unix_ms: u64) -> Result<BranchName, WorktreeError> {
    let secs = now_unix_ms / 1000;
    let days_since_epoch = secs / 86_400;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days_since_epoch)?;
    BranchName::parse(format!(
        "wt/{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}"
    ))
}

/// Pure checked UTC calendar conversion (Howard Hinnant's civil-from-days algorithm, `CS-36`).
fn civil_from_days(days_since_unix_epoch: u64) -> Result<(i64, u32, u32), WorktreeError> {
    let overflow = || WorktreeError::ArithmeticOverflow {
        context: "civil date conversion",
    };
    let epoch_days = i64::try_from(days_since_unix_epoch).map_err(|_| overflow())?;
    let shifted = epoch_days.checked_add(719_468).ok_or_else(overflow)?;
    let era = if shifted >= 0 {
        shifted / 146_097
    } else {
        shifted.checked_sub(146_096).ok_or_else(overflow)? / 146_097
    };
    let era_days = era.checked_mul(146_097).ok_or_else(overflow)?;
    let day_of_era = shifted.checked_sub(era_days).ok_or_else(overflow)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era / 1_460)
        .and_then(|val| val.checked_add(day_of_era / 36_524))
        .and_then(|val| val.checked_sub(day_of_era / 146_096))
        .ok_or_else(overflow)?
        / 365;
    let year_base = year_of_era
        .checked_add(era.checked_mul(400).ok_or_else(overflow)?)
        .ok_or_else(overflow)?;
    let year_days = year_of_era
        .checked_mul(365)
        .and_then(|val| val.checked_add(year_of_era / 4))
        .and_then(|val| val.checked_sub(year_of_era / 100))
        .ok_or_else(overflow)?;
    let day_of_year = day_of_era.checked_sub(year_days).ok_or_else(overflow)?;
    let march_month = day_of_year
        .checked_mul(5)
        .and_then(|val| val.checked_add(2))
        .ok_or_else(overflow)?
        / 153;
    let march_days = march_month
        .checked_mul(153)
        .and_then(|val| val.checked_add(2))
        .ok_or_else(overflow)?
        / 5;
    let day_of_month = day_of_year
        .checked_sub(march_days)
        .and_then(|val| val.checked_add(1))
        .ok_or_else(overflow)?;
    let month_num = if march_month < 10 {
        march_month.checked_add(3).ok_or_else(overflow)?
    } else {
        march_month.checked_sub(9).ok_or_else(overflow)?
    };
    let year = if month_num <= 2 {
        year_base.checked_add(1).ok_or_else(overflow)?
    } else {
        year_base
    };

    let month = u32::try_from(month_num).map_err(|_| overflow())?;
    let day = u32::try_from(day_of_month).map_err(|_| overflow())?;
    Ok((year, month, day))
}

/// Reset `source_cwd`, whose changes were carried over when its fingerprint was `carried_state`.
async fn clean_source_checkout(
    manager: &WorktreeManager,
    source_cwd: &Path,
    carried_state: &ContentDigest,
) -> (bool, Option<String>) {
    let lock = manager.repo_lock(source_cwd);
    let _guard = lock.lock().await;
    if let Err(err) = manager.git.discover_repo(source_cwd).await {
        return (false, Some(sanitize_terminal_text(&err.to_string())));
    }
    match manager.status(source_cwd, None, None).await {
        Ok(status) if &status.fingerprint == carried_state => {}
        Ok(_) => {
            let warning = "did not clean the source checkout because it changed meanwhile";
            return (false, Some(warning.to_owned()));
        }
        Err(err) => return (false, Some(sanitize_terminal_text(&err.to_string()))),
    }
    let reset = manager
        .git
        .run_in_dir(
            source_cwd,
            "reset",
            &os_args(&["reset", "--no-recurse-submodules", "--hard", "HEAD"]),
            &[],
            None,
            None,
        )
        .await;
    if let Err(err) = reset.and_then(|out| crate::git::ensure_success("reset", out)) {
        return (false, Some(sanitize_terminal_text(&err.to_string())));
    }
    let clean = manager
        .git
        .run_in_dir(
            source_cwd,
            "clean",
            &os_args(&["clean", "-fd"]),
            &[],
            None,
            None,
        )
        .await;
    if let Err(err) = clean.and_then(|out| crate::git::ensure_success("clean", out)) {
        return (false, Some(sanitize_terminal_text(&err.to_string())));
    }
    (true, None)
}

fn format_switch_summary(record: &SessionWorktreeRecord, source_cleaned: bool) -> String {
    let change_status = if !record.kept_changes {
        "started from clean HEAD"
    } else if source_cleaned {
        "uncommitted changes moved, source checkout cleaned"
    } else {
        "uncommitted changes carried over"
    };
    let branch_label = record
        .branch
        .as_ref()
        .map_or_else(|| "detached".to_owned(), ToString::to_string);
    let mode_label = match &record.strategy {
        MaterializedStrategy::GitWorktree { .. } => "git worktree",
        MaterializedStrategy::ReflinkCopy { reflink_status, .. } => {
            if reflink_status.is_reflink() {
                "reflink copy"
            } else {
                "snapshot copy"
            }
        }
    };
    sanitize_terminal_text(&format!(
        "Moved to {mode_label} {} on branch {branch_label} ({change_status}).",
        record.path.display()
    ))
}

fn describe_exit_risks(record: &SessionWorktreeRecord, status: &WorktreeStatus) -> Vec<String> {
    let mut risks = Vec::new();
    if status.dirty {
        risks.push("has uncommitted changes".to_owned());
    }
    if status.moved {
        risks.push("has new commits (branch will be kept)".to_owned());
    }
    if status.off_branch {
        if let Some(branch) = &record.branch {
            risks.push(format!(
                "HEAD is not on `{branch}`; detached commits could be lost"
            ));
        }
    }
    risks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_deterministic_utc_default_session_branch_name() {
        // 2026-12-25 01:02:03 UTC
        let unix_secs: u64 = 1_798_160_523;
        let branch = default_session_branch_name(unix_secs * 1000).unwrap();
        assert_eq!(branch.as_str(), "wt/20261225-010203");
    }

    #[test]
    fn exit_policy_decisions_match_safety_matrix() {
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::Keep, true, true, true),
            WorktreeExitAction::Keep
        );
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::Force, true, true, true),
            WorktreeExitAction::Remove
        );
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::RemoveClean, false, false, false),
            WorktreeExitAction::Remove
        );
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::RemoveClean, true, false, false),
            WorktreeExitAction::Prompt
        );
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::RemoveClean, false, true, false),
            WorktreeExitAction::Prompt
        );
        assert_eq!(
            decide_worktree_exit(WorktreeExitPolicy::Prompt, false, false, false),
            WorktreeExitAction::Prompt
        );
    }
}
