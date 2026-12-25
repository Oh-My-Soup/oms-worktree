//! `oms-worktree` — Managed Git worktree and `CoW`/reflink workspace isolation engine for OMS
//! (`[P1-21]`).
//!
//! # Security & Architectural Guarantees (RFC-0001, RFC-0002)
//! - `#![forbid(unsafe_code)]`: zero `unsafe` across the entire crate (`CS-15`, `CS-64`).
//! - `#![warn(clippy::arithmetic_side_effects)]`: checked/saturating arithmetic on all counts,
//!   byte totals, and date conversions (`CS-36`).
//! - **Confined Worktree Root**: every managed directory, snapshot copy, patch artifact, and
//!   recursive removal is strictly confined below `worktree_root` via
//!   [`oms_platform_fs_safe::WorkspaceBoundary`].
//! - **Git Flag-Injection & Traversal Defense**: branch names, git refs, slugs, worktree IDs,
//!   and run IDs reject leading `-`, `..`, `\`, NUL/control bytes, `.git` metadata targets, and
//!   Windows reserved device names (`CS-27`, `CS-34`).
//! - **Hostile-Repository Hardening**: every Git subprocess runs via
//!   [`oms_confinement::spawn_clean_env`] with a cleared environment (no ambient API keys or
//!   tokens), explicit timeout and output ceilings (`CS-37`), disabled repo hooks/fsmonitor, and
//!   credential-redacted error diagnostics (`CS-54`, `CS-55`, `R19`).
//! - **Mandatory Dry-Run Patch Verification**: [`WorktreeManager::apply_captured_patch`] re-verifies
//!   the patch SHA-256 digest, target path containment, `.git` write guard, and executes
//!   `git apply --check` BEFORE any target file is mutated.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod copy;
pub mod error;
mod git;
pub mod manager;
pub mod ownership;
pub mod patch;
pub mod sanitize;
pub mod session;
pub mod types;

pub use copy::{
    CopyLimits, CopySummary, DEFAULT_MAX_COPY_DEPTH, DEFAULT_MAX_COPY_ENTRIES,
    DEFAULT_MAX_COPY_FILE_BYTES, DEFAULT_MAX_COPY_TOTAL_BYTES, copy_workspace_confined,
    remove_dir_confined,
};
pub use error::{
    MAX_ERROR_DIAGNOSTIC_BYTES, REDACTED_PLACEHOLDER, WorktreeError, redact_sensitive_text,
};
pub use git::{DEFAULT_GIT_TIMEOUT, DEFAULT_MAX_GIT_OUTPUT_BYTES};
pub use manager::{
    AddWorktreeRequest, ClearFailure, ClearWorktreesOptions, ClearWorktreesReport,
    DEFAULT_MAX_LISTED_WORKTREES, IsolatedRunRequest, IsolatedWorkspace,
    MAX_DISAMBIGUATION_ATTEMPTS, ManagedWorktree, ManagedWorktreeEntry, RemoveWorktreeReport,
    RemoveWorktreeRequest, WorktreeConfig, WorktreeManager, WorktreeStatus,
};
pub use ownership::{
    ISOLATION_OWNER_FILENAME, IsolationOwnerRecord, OwnerLiveness, SANDBOX_BASELINE_GIT_DIRNAME,
    SANDBOX_WORKSPACE_DIRNAME, WORKTREE_META_FILENAME, WorktreeMetaRecord, check_owner_liveness,
    read_worktree_meta, write_owner_marker, write_worktree_meta,
};
pub use patch::{
    ApplyPatchOptions, ApplyPatchReport, CaptureBranchOptions, CapturePatchOptions, CapturedBranch,
    CapturedBranchOutcome, CapturedPatch, DEFAULT_MAX_PATCH_BYTES, HARD_MAX_PATCH_BYTES,
    MAX_PATCH_TOUCHED_FILES, PatchApplyStatus, PatchCheckOutcome,
};
pub use sanitize::{
    hash_path_prefix, sanitize_branch_to_slug, sanitize_raw_slug, validate_git_flag_safe,
    validate_patch_relative_path,
};
pub use session::{
    ExitCleanupReport, MAX_SESSION_WORKTREES, SessionSwitchOutcome, SessionSwitchRequest,
    SessionWorktreeRecord, SessionWorktreeTracker, WorktreeCommand, WorktreeExitDecision,
    WorktreeExitPlanEntry, decide_worktree_exit, default_session_branch_name,
};
pub use types::{
    BranchName, CommitSha, CopyMechanism, GitRef, IsolationRunId, MAX_BRANCH_NAME_LEN,
    MAX_GIT_REF_LEN, MAX_ISOLATION_RUN_ID_LEN, MAX_WORKTREE_ID_LEN, MAX_WORKTREE_SLUG_LEN,
    ManagedWorktreeKind, MaterializedStrategy, ReflinkStatus, SymlinkCopyPolicy,
    WorktreeCheckoutMode, WorktreeExitAction, WorktreeExitPolicy, WorktreeId, WorktreePresence,
    WorktreeSlug, WorktreeStrategy,
};
