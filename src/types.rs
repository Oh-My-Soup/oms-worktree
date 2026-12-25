//! Typed identifiers, strategies, and state enums for `oms-worktree` (`CS-27`, `CS-83`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    error::WorktreeError,
    sanitize::{
        validate_branch_name, validate_commit_sha, validate_git_ref, validate_isolation_run_id,
        validate_worktree_id, validate_worktree_slug,
    },
};

/// Maximum length in bytes of a [`WorktreeId`].
pub const MAX_WORKTREE_ID_LEN: usize = 128;

/// Maximum length in bytes of a [`WorktreeSlug`].
pub const MAX_WORKTREE_SLUG_LEN: usize = 96;

/// Maximum length in bytes of a [`BranchName`].
pub const MAX_BRANCH_NAME_LEN: usize = 200;

/// Maximum length in bytes of a [`GitRef`].
pub const MAX_GIT_REF_LEN: usize = 256;

/// Maximum length in bytes of an [`IsolationRunId`].
pub const MAX_ISOLATION_RUN_ID_LEN: usize = 96;

/// Validated unique identifier of a managed worktree directory entry (`CS-27`).
///
/// Always a single safe path segment (`[A-Za-z0-9][A-Za-z0-9._-]*`), never starting with `-`,
/// never `.` or `..`, and portable across Linux, macOS, and Windows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct WorktreeId(String);

impl WorktreeId {
    /// Validate and construct a [`WorktreeId`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_worktree_id(raw.as_ref()).map(Self)
    }

    /// Borrow the validated identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorktreeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WorktreeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated single-component filesystem slug derived from a branch or task label.
///
/// Rejects path traversal (`..`, `/`, `\`), leading `-` (flag injection), NUL/control bytes,
/// and Windows reserved device names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct WorktreeSlug(String);

impl WorktreeSlug {
    /// Validate and construct a [`WorktreeSlug`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_worktree_slug(raw.as_ref()).map(Self)
    }

    /// Borrow the validated slug string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorktreeSlug {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WorktreeSlug {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated Git branch name safe against flag injection and ref-format traversal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BranchName(String);

impl BranchName {
    /// Validate and construct a [`BranchName`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_branch_name(raw.as_ref()).map(Self)
    }

    /// Borrow the validated branch name (without `refs/heads/`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Full Git reference path `refs/heads/<branch>`.
    pub fn full_ref(&self) -> String {
        format!("refs/heads/{}", self.0)
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BranchName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated Git commit-ish / ref target (such as `HEAD`, a commit SHA, tag, or branch).
///
/// Rejects leading `-` git-flag injection, `..` traversal, whitespace, and control bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct GitRef(String);

impl GitRef {
    /// Validate and construct a [`GitRef`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_git_ref(raw.as_ref()).map(Self)
    }

    /// Canonical `HEAD` ref.
    pub fn head() -> Self {
        Self("HEAD".to_owned())
    }

    /// Borrow the validated commit-ish string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GitRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for GitRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated identifier for a subagent `isolated: true` execution run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct IsolationRunId(String);

impl IsolationRunId {
    /// Validate and construct an [`IsolationRunId`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_isolation_run_id(raw.as_ref()).map(Self)
    }

    /// Borrow the validated run ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Default branch name for capturing this run's commits: `oms/task/<run_id>`.
    pub fn default_task_branch(&self) -> Result<BranchName, WorktreeError> {
        BranchName::parse(format!("oms/task/{}", self.0))
    }
}

impl fmt::Display for IsolationRunId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IsolationRunId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated Git object identifier (40-char SHA-1 or 64-char SHA-256 lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CommitSha(String);

impl CommitSha {
    /// Validate and construct a [`CommitSha`].
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, WorktreeError> {
        validate_commit_sha(raw.as_ref()).map(Self)
    }

    /// Borrow the lowercase hex object ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Short 7-character prefix for human-readable status messages.
    pub fn short(&self) -> &str {
        self.0.get(..7).unwrap_or(&self.0)
    }
}

impl fmt::Display for CommitSha {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CommitSha {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Requested worktree/sandbox materialization strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeStrategy {
    /// Linked Git worktree (`git worktree add`). Fails closed on non-git or unborn directories.
    GitWorktree,
    /// Confined copy-on-write / reflink / snapshot copy sandbox. Works for both git and non-git
    /// workspaces without modifying the source repository's worktree registry or refs.
    ReflinkCopy,
    /// Automatically chooses [`Self::GitWorktree`] for non-bare Git checkouts with at least one
    /// commit, falling back to [`Self::ReflinkCopy`] for non-git or unborn workspaces.
    #[default]
    Auto,
}

/// Underlying file-copy mechanism used during a [`WorktreeStrategy::ReflinkCopy`] snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyMechanism {
    /// Filesystem supports copy-on-write extent cloning (`copy_file_range` / `FICLONE` on Linux,
    /// APFS `clonefile` on macOS).
    KernelReflink,
    /// Portable bounded data copy fallback (e.g. ext4, tmpfs, NTFS, or cross-device copy).
    StandardCopy,
}

/// Result of probing filesystem CoW/reflink support during a snapshot copy (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReflinkStatus {
    /// Filesystem verified `CoW` extent cloning support.
    Supported {
        /// Mechanism confirmed by the probe.
        mechanism: CopyMechanism,
    },
    /// Filesystem did not support `CoW` cloning; fell back cleanly to bounded data copy.
    FallbackCopy {
        /// Diagnostic reason why reflink was not available.
        reason: String,
    },
}

impl ReflinkStatus {
    /// Returns `true` when true `CoW` reflink cloning was confirmed.
    pub const fn is_reflink(&self) -> bool {
        matches!(self, Self::Supported { .. })
    }

    /// Returns the fallback explanation when standard copying was used.
    pub fn fallback_reason(&self) -> Option<&str> {
        match self {
            Self::Supported { .. } => None,
            Self::FallbackCopy { reason } => Some(reason.as_str()),
        }
    }
}

/// Actual strategy materialized on disk for a worktree or isolated workspace (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum MaterializedStrategy {
    /// Linked Git worktree created with `git worktree add`.
    GitWorktree {
        /// Checked-out branch name when attached to a local branch.
        branch: Option<BranchName>,
        /// Commit SHA at worktree creation time.
        base_commit: CommitSha,
        /// `true` when created in detached-HEAD mode.
        detached: bool,
    },
    /// Isolated CoW/reflink/snapshot workspace copy with a private sibling baseline store.
    ReflinkCopy {
        /// Whether `CoW` reflinks were confirmed or standard copy fallback was used.
        reflink_status: ReflinkStatus,
        /// Whether the source directory was a Git repository.
        source_is_git: bool,
        /// Source `HEAD` commit SHA when the source was a Git repository with commits.
        base_commit: Option<CommitSha>,
    },
}

/// Classification of an entry discovered inside the confined worktree root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedWorktreeKind {
    /// Linked Git worktree (`.git` file pointing to parent repo worktree admin dir).
    GitWorktree,
    /// Managed snapshot / reflink workspace copy created via `WorktreeStrategy::ReflinkCopy`.
    SnapshotSandbox,
    /// Subagent `isolated: true` execution sandbox with an ownership marker.
    TaskIsolation,
    /// Empty leftover directory under the worktree root.
    Empty,
    /// Unrecognized non-empty leftover directory under the worktree root.
    Stray,
}

/// How symlinks inside a source workspace are handled during [`WorktreeStrategy::ReflinkCopy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkCopyPolicy {
    /// Recreate symlinks whose resolved target stays strictly within the source workspace root;
    /// fail closed on any symlink escaping the source workspace.
    #[default]
    RecreateIntraWorkspace,
    /// Skip all symlinks without copying or following them.
    Skip,
    /// Reject any symlink encountered inside the source workspace (fail closed).
    RejectAny,
}

/// Session exit policy for worktrees created via `/wt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeExitPolicy {
    /// Always keep session-owned worktrees on exit.
    Keep,
    /// Automatically remove clean, unmoved, on-branch worktrees; prompt for all others.
    #[default]
    RemoveClean,
    /// Unconditionally remove all session-owned worktrees on exit.
    Force,
    /// Always prompt before removing any session-owned worktree.
    Prompt,
}

/// How a managed Git worktree attaches to a branch or commit (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WorktreeCheckoutMode {
    /// Create a new local branch (`git worktree add -b` or `-B` when `force_reset` is `true`).
    CreateBranch {
        /// Validated branch name to create or reset.
        branch: BranchName,
        /// Reset the branch if it already exists (`-B`).
        force_reset: bool,
    },
    /// Check out an already-existing local branch (`git worktree add <path> <branch>`).
    ExistingBranch {
        /// Validated existing local branch name.
        branch: BranchName,
    },
    /// Detached `HEAD` checkout (`git worktree add --detach`).
    Detached,
}

/// Presence and kind of directory inspected by [`crate::WorktreeManager::status`] (`CS-83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreePresence {
    /// Directory does not exist on disk.
    Missing,
    /// Active Git checkout or linked Git worktree.
    GitCheckout,
    /// Managed `ReflinkCopy` snapshot workspace backed by a private sibling baseline store.
    SnapshotWorkspace,
    /// Plain non-git directory without baseline metadata.
    PlainDirectory,
}

/// Decision produced by evaluating [`WorktreeExitPolicy`] against a worktree's live state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeExitAction {
    /// Leave the worktree on disk.
    Keep,
    /// Remove the worktree automatically.
    Remove,
    /// Ask the operator before removing.
    Prompt,
}
