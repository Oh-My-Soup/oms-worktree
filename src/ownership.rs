//! Ownership markers and metadata sidecars for managed worktrees and task-isolation sandboxes.
//!
//! Writing an ownership marker before materializing a sandbox prevents concurrent `clear` sweeps
//! from deleting an active subagent's directory, while verifying both PID liveness and the OS
//! process start-time token prevents recycled PIDs from pinning crashed leftovers live.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use oms_contracts::SessionId;
use oms_platform_user::{canonicalize, replace_public_file};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
use crate::{
    error::WorktreeError,
    types::{
        BranchName, CommitSha, IsolationRunId, ManagedWorktreeKind, ReflinkStatus, WorktreeId,
    },
};

/// Ownership marker file stored inside a task-isolation sandbox base directory.
pub const ISOLATION_OWNER_FILENAME: &str = ".oms-isolation-owner.json";

/// Metadata sidecar stored inside a managed worktree or sandbox base directory.
pub const WORKTREE_META_FILENAME: &str = ".oms-worktree-meta.json";

/// Subdirectory inside a `ReflinkCopy` or task-isolation base directory holding the working tree.
pub const SANDBOX_WORKSPACE_DIRNAME: &str = "workspace";

/// Subdirectory inside a `ReflinkCopy` base directory holding its private bare baseline Git ODB.
pub const SANDBOX_BASELINE_GIT_DIRNAME: &str = "baseline.git";

/// Maximum size in bytes of a JSON sidecar file we are willing to read (`64 KiB`, `CS-37`).
const MAX_SIDECAR_BYTES: u64 = 64 * 1024;

/// Recorded owner process of a task-isolation sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationOwnerRecord {
    /// PID of the OMS process that created and owns the sandbox.
    pub pid: u32,
    /// Validated subagent isolation run ID.
    pub run_id: IsolationRunId,
    /// Boot-stable OS process start-time token to defeat PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_token: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional owning OMS session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Persistent provenance metadata recorded for a managed worktree or snapshot sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeMetaRecord {
    /// Stable identifier of this managed worktree entry.
    pub worktree_id: WorktreeId,
    /// Classification of this managed entry.
    pub kind: ManagedWorktreeKind,
    /// Canonical source workspace or repository root this entry was forked from.
    pub source_dir: PathBuf,
    /// Branch name associated with this worktree (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
    /// Base commit SHA in the source Git repository (if source was a Git repo with commits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<CommitSha>,
    /// Baseline Git tree OID captured immediately after materializing the sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_tree: Option<CommitSha>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional session identifier owning this worktree (`/wt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional subagent run identifier (`isolated: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<IsolationRunId>,
    /// Verified `CoW` reflink or fallback copy status (for `ReflinkCopy` entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflink_status: Option<ReflinkStatus>,
}

/// Result of checking a sandbox's ownership marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerLiveness {
    /// Owner PID is still alive and its start token (when present) matches.
    Live,
    /// Owner PID no longer exists or has been recycled by a different process.
    Dead,
    /// Marker is absent, unreadable, or malformed (safe to classify as orphaned).
    MissingOrMalformed,
}

/// Atomically write the current process as owner of the sandbox at `base_dir` (`CS-49`).
pub fn write_owner_marker(
    base_dir: &Path,
    run_id: &IsolationRunId,
    created_at_ms: u64,
    session_id: Option<SessionId>,
) -> Result<IsolationOwnerRecord, WorktreeError> {
    let pid = std::process::id();
    let start_token = system::process_start_token(pid);
    let record = IsolationOwnerRecord {
        pid,
        run_id: run_id.clone(),
        start_token,
        created_at_ms,
        session_id,
    };
    let encoded = serde_json::to_vec_pretty(&record).map_err(|err| WorktreeError::Metadata {
        operation: "serialize isolation owner marker",
        reason: err.to_string(),
    })?;
    let path = base_dir.join(ISOLATION_OWNER_FILENAME);
    replace_public_file(&path, &encoded).map_err(|source| WorktreeError::Io {
        operation: "write isolation owner marker",
        source,
    })?;
    Ok(record)
}

/// Check whether the owner recorded in `base_dir` is still live.
pub fn check_owner_liveness(base_dir: &Path) -> OwnerLiveness {
    let path = base_dir.join(ISOLATION_OWNER_FILENAME);
    let Ok(bytes) = read_bounded_sidecar(&path) else {
        return OwnerLiveness::MissingOrMalformed;
    };
    let Ok(record) = serde_json::from_slice::<IsolationOwnerRecord>(&bytes) else {
        return OwnerLiveness::MissingOrMalformed;
    };
    if record.pid == 0 {
        return OwnerLiveness::MissingOrMalformed;
    }
    if !system::is_process_alive(record.pid) {
        return OwnerLiveness::Dead;
    }
    if let Some(expected_token) = record
        .start_token
        .as_deref()
        .filter(|token| !token.is_empty())
    {
        if let Some(actual_token) = system::process_start_token(record.pid) {
            if actual_token != expected_token {
                return OwnerLiveness::Dead;
            }
        }
    }
    OwnerLiveness::Live
}

/// Atomically write a [`WorktreeMetaRecord`] sidecar inside `base_dir` (`CS-49`).
pub fn write_worktree_meta(
    base_dir: &Path,
    record: &WorktreeMetaRecord,
) -> Result<(), WorktreeError> {
    let mut normalized = record.clone();
    if let Ok(real_source) = canonicalize(&record.source_dir) {
        normalized.source_dir = real_source;
    }
    let encoded =
        serde_json::to_vec_pretty(&normalized).map_err(|err| WorktreeError::Metadata {
            operation: "serialize worktree metadata",
            reason: err.to_string(),
        })?;
    let path = base_dir.join(WORKTREE_META_FILENAME);
    replace_public_file(&path, &encoded).map_err(|source| WorktreeError::Io {
        operation: "write worktree metadata",
        source,
    })
}

/// Read a [`WorktreeMetaRecord`] sidecar from `base_dir`, returning `Ok(None)` if absent.
pub fn read_worktree_meta(base_dir: &Path) -> Result<Option<WorktreeMetaRecord>, WorktreeError> {
    read_meta_record_file(&base_dir.join(WORKTREE_META_FILENAME))
}

/// Read and parse a bounded, non-symlink [`WorktreeMetaRecord`] JSON file at `path`, returning
/// `Ok(None)` only when `path` does not exist.
pub(crate) fn read_meta_record_file(
    path: &Path,
) -> Result<Option<WorktreeMetaRecord>, WorktreeError> {
    let bytes = match read_bounded_sidecar(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(WorktreeError::Io {
                operation: "read worktree metadata",
                source,
            });
        }
    };
    serde_json::from_slice::<WorktreeMetaRecord>(&bytes)
        .map(Some)
        .map_err(|err| WorktreeError::Metadata {
            operation: "parse worktree metadata",
            reason: err.to_string(),
        })
}

fn read_bounded_sidecar(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sidecar must be a regular non-symlink file",
        ));
    }
    if meta.len() > MAX_SIDECAR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sidecar exceeds maximum allowed size",
        ));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SIDECAR_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SIDECAR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sidecar exceeds maximum allowed size",
        ));
    }
    Ok(bytes)
}
