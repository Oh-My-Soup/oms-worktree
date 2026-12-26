//! Managed Git and `CoW`/reflink worktree engine (`WorktreeManager`) and configuration.

mod clear;
mod inspect;
mod isolation;
mod lifecycle;

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use oms_contracts::{ContentDigest, SessionId};
use oms_platform_fs_safe::WorkspaceBoundary;
use oms_platform_user::canonicalize;
use oms_sdk::{Clock, SystemClock};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    copy::CopyLimits,
    error::WorktreeError,
    git::{DEFAULT_GIT_TIMEOUT, DEFAULT_MAX_GIT_OUTPUT_BYTES, GitRunner},
    ownership::{read_meta_record_file, write_worktree_meta},
    patch::DEFAULT_MAX_PATCH_BYTES,
    types::{
        BranchName, CommitSha, GitRef, IsolationRunId, ManagedWorktreeKind, MaterializedStrategy,
        ReflinkStatus, WorktreeCheckoutMode, WorktreeId, WorktreePresence, WorktreeSlug,
        WorktreeStrategy,
    },
};

/// Reserved hidden directory inside `worktree_root` holding provenance metadata records.
pub(crate) const META_STORE_DIRNAME: &str = ".oms-meta";

/// Reserved hidden directory inside `worktree_root` holding short-lived temporary Git index files.
pub(crate) const TEMP_INDEX_DIRNAME: &str = ".oms-temp";

/// Default maximum number of managed worktrees returned by [`WorktreeManager::list`] (`CS-37`).
pub const DEFAULT_MAX_LISTED_WORKTREES: usize = 512;

/// Maximum numeric disambiguation suffixes (`-2`, `-3`, ...) attempted when allocating a path.
pub const MAX_DISAMBIGUATION_ATTEMPTS: usize = 100;

/// Configuration for constructing a [`WorktreeManager`].
#[derive(Debug, Clone)]
pub struct WorktreeConfig {
    /// Absolute directory under which all managed worktrees and sandboxes are confined.
    pub worktree_root: PathBuf,
    /// Optional explicit path to the `git` executable (auto-discovered outside workspaces if `None`).
    pub git_binary: Option<PathBuf>,
    /// Per-command Git subprocess timeout (`CS-37`).
    pub git_timeout: Duration,
    /// Maximum stdout+stderr bytes captured from a Git subprocess (`CS-37`).
    pub max_git_output_bytes: usize,
    /// Maximum entries returned by [`WorktreeManager::list`] (`CS-37`).
    pub max_listed_worktrees: usize,
    /// Default bounds and exclusion rules for [`WorktreeStrategy::ReflinkCopy`] snapshots.
    pub default_copy_limits: CopyLimits,
    /// Default maximum unified patch byte size for capture and apply (`CS-37`).
    pub default_max_patch_bytes: usize,
}

impl WorktreeConfig {
    /// Create a configuration rooted at `worktree_root` with conservative OMS defaults.
    pub fn new(worktree_root: impl Into<PathBuf>) -> Self {
        Self {
            worktree_root: worktree_root.into(),
            git_binary: None,
            git_timeout: DEFAULT_GIT_TIMEOUT,
            max_git_output_bytes: DEFAULT_MAX_GIT_OUTPUT_BYTES,
            max_listed_worktrees: DEFAULT_MAX_LISTED_WORKTREES,
            default_copy_limits: CopyLimits::default(),
            default_max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
        }
    }
}

/// Request to create a managed worktree via [`WorktreeManager::add`].
#[derive(Debug, Clone)]
pub struct AddWorktreeRequest {
    /// Source Git repository or non-git workspace directory.
    pub source_dir: PathBuf,
    /// How a Git worktree attaches to a branch or detached `HEAD` (`CS-83`).
    pub checkout_mode: WorktreeCheckoutMode,
    /// Optional explicit directory slug (derived from branch or source folder name when `None`).
    pub slug: Option<WorktreeSlug>,
    /// Base Git commit-ish to check out (`HEAD` when `None`). Ignored for
    /// [`WorktreeCheckoutMode::ExistingBranch`] (which resolves the branch tip) and non-git
    /// snapshots.
    pub base_ref: Option<GitRef>,
    /// Materialization strategy (`GitWorktree`, `ReflinkCopy`, or `Auto`).
    pub strategy: WorktreeStrategy,
    /// Carry uncommitted working-tree changes from `source_dir` into the new Git worktree.
    pub keep_changes: bool,
    /// Optional copy limits override when [`WorktreeStrategy::ReflinkCopy`] is used.
    pub copy_limits: Option<CopyLimits>,
    /// Optional OMS session owning this worktree (`/wt`).
    pub session_id: Option<SessionId>,
}

impl AddWorktreeRequest {
    /// Build a default request to create a worktree from `source_dir` on a new `branch`.
    pub fn for_branch(source_dir: impl Into<PathBuf>, branch: BranchName) -> Self {
        Self {
            source_dir: source_dir.into(),
            checkout_mode: WorktreeCheckoutMode::CreateBranch {
                branch,
                force_reset: false,
            },
            slug: None,
            base_ref: None,
            strategy: WorktreeStrategy::Auto,
            keep_changes: false,
            copy_limits: None,
            session_id: None,
        }
    }

    /// Build a request for a [`WorktreeStrategy::ReflinkCopy`] snapshot sandbox with a safe slug.
    pub fn for_snapshot(source_dir: impl Into<PathBuf>, slug: WorktreeSlug) -> Self {
        Self {
            source_dir: source_dir.into(),
            checkout_mode: WorktreeCheckoutMode::Detached,
            slug: Some(slug),
            base_ref: None,
            strategy: WorktreeStrategy::ReflinkCopy,
            keep_changes: true,
            copy_limits: None,
            session_id: None,
        }
    }

    /// Branch associated with this request, if any.
    pub const fn branch(&self) -> Option<&BranchName> {
        match &self.checkout_mode {
            WorktreeCheckoutMode::CreateBranch { branch, .. }
            | WorktreeCheckoutMode::ExistingBranch { branch } => Some(branch),
            WorktreeCheckoutMode::Detached => None,
        }
    }
}

/// Newly created managed worktree returned by [`WorktreeManager::add`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedWorktree {
    /// Stable identifier of this worktree under the confined worktree root.
    pub id: WorktreeId,
    /// Canonical filesystem path of the usable working tree directory.
    pub path: PathBuf,
    /// Canonical path of the container base directory under `worktree_root` (equals `path` for
    /// linked Git worktrees; parent of `workspace/` for snapshot sandboxes).
    pub base_dir: PathBuf,
    /// Canonical path of the source repository or workspace.
    pub source_dir: PathBuf,
    /// Concrete strategy materialized on disk.
    pub strategy: MaterializedStrategy,
    /// Whether uncommitted changes from the source checkout were carried over.
    pub kept_changes: bool,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional owning OMS session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Discovered entry returned by [`WorktreeManager::list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedWorktreeEntry {
    /// Entry identifier (directory name under `worktree_root`).
    pub id: WorktreeId,
    /// Canonical path of the working directory (or base dir for empty/stray entries).
    pub path: PathBuf,
    /// Canonical path of the top-level directory inside `worktree_root`.
    pub base_dir: PathBuf,
    /// Classification of this entry.
    pub kind: ManagedWorktreeKind,
    /// Source repository or workspace directory when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    /// Branch name when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
    /// `CoW` reflink status for snapshot/isolation copies when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflink_status: Option<ReflinkStatus>,
    /// When `Some`, this entry is unhealthy/orphaned. [`WorktreeManager::clear_worktrees`] considers
    /// it without `include_live`, but keeps it if removing it could lose work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orphan_reason: Option<String>,
}

impl ManagedWorktreeEntry {
    /// Returns `true` when the entry is classified as orphaned.
    pub const fn is_orphaned(&self) -> bool {
        self.orphan_reason.is_some()
    }
}

/// Request to remove a single managed worktree via [`WorktreeManager::remove`].
#[derive(Debug, Clone)]
pub struct RemoveWorktreeRequest {
    /// Identifier of the managed worktree under `worktree_root`.
    pub id: WorktreeId,
    /// Force removal even if the worktree contains uncommitted modifications.
    pub force: bool,
    /// Also delete the associated local branch in the parent Git repository (only when the branch
    /// has not moved past `base_commit`, or when `force_delete_branch` is `true`).
    pub delete_branch: bool,
    /// Delete the branch even if it carries new commits (requires `delete_branch: true`).
    pub force_delete_branch: bool,
}

impl RemoveWorktreeRequest {
    /// Construct a removal request for `id` that keeps the branch.
    pub fn new(id: WorktreeId) -> Self {
        Self {
            id,
            force: true,
            delete_branch: false,
            force_delete_branch: false,
        }
    }
}

/// Outcome of [`WorktreeManager::remove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveWorktreeReport {
    /// Removed worktree identifier.
    pub id: WorktreeId,
    /// Path that was removed.
    pub removed_path: PathBuf,
    /// Branch deleted alongside the worktree, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_branch: Option<BranchName>,
    /// Branch preserved (for example because it carried new commits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_branch: Option<BranchName>,
}

/// Request for [`WorktreeManager::clear_worktrees`]. The default considers only orphaned entries
/// and removes nothing that could be missed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClearWorktreesRequest {
    /// Repository or workspace whose entries to remove, in addition to empty directories. `None`
    /// stands for all of them, which takes effect only with `force`.
    pub source_dir: Option<PathBuf>,
    /// Also remove live entries instead of only orphaned ones.
    pub include_live: bool,
    /// Report what would be removed without changing anything.
    pub dry_run: bool,
    /// Remove entries even if they have changes, cannot be checked, or are in use.
    pub force: bool,
}

/// Entry that [`WorktreeManager::clear_worktrees`] kept although it matched the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearProtected {
    /// Entry identifier.
    pub id: WorktreeId,
    /// Path of the entry.
    pub path: PathBuf,
    /// Why removing it could lose work.
    pub reason: String,
}

/// Failure record for an individual worktree during [`WorktreeManager::clear_worktrees`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearFailure {
    /// Entry identifier that failed to clear.
    pub id: WorktreeId,
    /// Path of the entry.
    pub path: PathBuf,
    /// Redacted error description.
    pub error: String,
}

/// Report returned by [`WorktreeManager::clear_worktrees`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClearWorktreesReport {
    /// Worktrees removed on disk.
    pub removed: Vec<WorktreeId>,
    /// Worktrees kept untouched, including those in `protected`.
    pub kept: Vec<WorktreeId>,
    /// Worktrees that matched the request but could lose work, and why.
    #[serde(default)]
    pub protected: Vec<ClearProtected>,
    /// Worktrees that would be removed (populated when `dry_run: true`).
    pub would_remove: Vec<WorktreeId>,
    /// Per-entry failures encountered during removal.
    pub failed: Vec<ClearFailure>,
}

/// Live status snapshot returned by [`WorktreeManager::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeStatus {
    /// Canonical path inspected.
    pub path: PathBuf,
    /// Presence and directory kind (`CS-83`).
    pub presence: WorktreePresence,
    /// Current checked-out local branch (`None` when detached or non-git).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
    /// Current `HEAD` commit SHA (`None` when unborn or non-git).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<CommitSha>,
    /// `true` if there are any staged, unstaged, or untracked modifications relative to baseline.
    pub dirty: bool,
    /// Number of staged paths (Git checkouts).
    pub staged_count: usize,
    /// Number of unstaged modified/deleted paths.
    pub unstaged_count: usize,
    /// Number of untracked paths.
    pub untracked_count: usize,
    /// `true` when the expected branch tip moved past `base_commit`.
    pub moved: bool,
    /// `true` when `HEAD` is detached or on a different branch than `expected_branch`.
    pub off_branch: bool,
    /// Deterministically ordered list of changed relative file paths.
    pub changed_files: Vec<String>,
    /// Content fingerprint that changes whenever `HEAD`, branch tip, or dirty file state changes.
    pub fingerprint: ContentDigest,
}

impl WorktreeStatus {
    /// Returns `true` when the inspected working tree directory exists on disk.
    pub const fn is_present(&self) -> bool {
        !matches!(self.presence, WorktreePresence::Missing)
    }

    /// Returns `true` when the inspected directory is a Git checkout or linked worktree.
    pub const fn is_git(&self) -> bool {
        matches!(self.presence, WorktreePresence::GitCheckout)
    }
}

/// Request to spin up a subagent `isolated: true` workspace via
/// [`WorktreeManager::prepare_isolated_run`].
#[derive(Debug, Clone)]
pub struct IsolatedRunRequest {
    /// Unique validated run identifier (also used as default `oms/task/<run_id>` branch suffix).
    pub run_id: IsolationRunId,
    /// Source Git repository or non-git workspace directory.
    pub source_dir: PathBuf,
    /// Materialization strategy (`Auto`, `GitWorktree`, or `ReflinkCopy`).
    pub strategy: WorktreeStrategy,
    /// Optional base Git ref (defaults to `HEAD` when source is a Git repository).
    pub base_ref: Option<GitRef>,
    /// Carry uncommitted changes from `source_dir` into the isolated workspace while still
    /// baselining AFTER materialization so `capture_patch` captures only the subagent's delta.
    pub carry_uncommitted_changes: bool,
    /// Optional copy limits override for `ReflinkCopy`.
    pub copy_limits: Option<CopyLimits>,
    /// Optional OMS session owning the subagent run.
    pub session_id: Option<SessionId>,
}

impl IsolatedRunRequest {
    /// Create a default `Auto`-strategy isolated run request carrying uncommitted changes cleanly.
    pub fn new(run_id: IsolationRunId, source_dir: impl Into<PathBuf>) -> Self {
        Self {
            run_id,
            source_dir: source_dir.into(),
            strategy: WorktreeStrategy::Auto,
            base_ref: None,
            carry_uncommitted_changes: true,
            copy_limits: None,
            session_id: None,
        }
    }
}

/// Handle to a prepared subagent `isolated: true` workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolatedWorkspace {
    /// Subagent run identifier.
    pub run_id: IsolationRunId,
    /// Managed worktree identifier under `worktree_root`.
    pub worktree_id: WorktreeId,
    /// Canonical path of the isolated working tree where the subagent executes.
    pub workspace_path: PathBuf,
    /// Canonical path of the container base directory holding owner marker and baseline metadata.
    pub base_dir: PathBuf,
    /// Canonical path of the source repository or workspace.
    pub source_dir: PathBuf,
    /// Strategy materialized on disk.
    pub strategy: MaterializedStrategy,
    /// Git tree OID representing the exact starting state of `workspace_path`.
    pub baseline_tree: CommitSha,
    /// Path to the external private bare Git ODB (populated for `ReflinkCopy` sandboxes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_git_dir: Option<PathBuf>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Managed Git and `CoW`/reflink worktree isolation engine.
///
/// All managed directories are strictly confined below [`Self::worktree_root`] using
/// [`WorkspaceBoundary`]. Target-repository mutations (`capture_branch`, `apply_captured_patch`,
/// `remove`) are serialized per canonical repository path with in-instance async locks (`CS-21`).
pub struct WorktreeManager {
    pub(crate) config: WorktreeConfig,
    pub(crate) boundary: WorkspaceBoundary,
    pub(crate) git: GitRunner,
    pub(crate) clock: Arc<dyn Clock>,
    repo_locks: Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>,
}

impl std::fmt::Debug for WorktreeManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorktreeManager")
            .field("worktree_root", &self.boundary.as_path())
            .field("git_timeout", &self.config.git_timeout)
            .field("max_listed_worktrees", &self.config.max_listed_worktrees)
            .finish_non_exhaustive()
    }
}

impl WorktreeManager {
    /// Construct a [`WorktreeManager`] using the system wall clock.
    pub fn new(config: WorktreeConfig) -> Result<Self, WorktreeError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Construct a [`WorktreeManager`] with an injectable [`Clock`] (enabling deterministic tests,
    /// `CS-20`, `CS-52`).
    pub fn with_clock(
        mut config: WorktreeConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, WorktreeError> {
        if !config.worktree_root.is_absolute() {
            return Err(WorktreeError::InvalidInput {
                field: "worktree_root",
                reason: "worktree_root must be an absolute path".to_owned(),
            });
        }
        fs::create_dir_all(&config.worktree_root).map_err(|source| WorktreeError::Io {
            operation: "create worktree_root directory",
            source,
        })?;
        let canonical_root =
            canonicalize(&config.worktree_root).map_err(|source| WorktreeError::Io {
                operation: "canonicalize worktree_root",
                source,
            })?;
        config.worktree_root.clone_from(&canonical_root);

        let boundary = WorkspaceBoundary::new(&canonical_root)?;
        fs::create_dir_all(canonical_root.join(META_STORE_DIRNAME)).map_err(|source| {
            WorktreeError::Io {
                operation: "create worktree metadata store directory",
                source,
            }
        })?;
        fs::create_dir_all(canonical_root.join(TEMP_INDEX_DIRNAME)).map_err(|source| {
            WorktreeError::Io {
                operation: "create worktree temporary index directory",
                source,
            }
        })?;

        let git = GitRunner::discover(
            config.git_binary.as_deref(),
            &[canonical_root.as_path()],
            config.git_timeout,
            config.max_git_output_bytes,
        )?;

        Ok(Self {
            config,
            boundary,
            git,
            clock,
            repo_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Canonical path of the confined worktree root.
    pub fn worktree_root(&self) -> &Path {
        self.boundary.as_path()
    }

    /// Containment boundary enforcing that managed directories never escape [`Self::worktree_root`].
    pub fn boundary(&self) -> &WorkspaceBoundary {
        &self.boundary
    }

    /// Clock used for deterministic timestamps.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(crate) fn meta_store_dir(&self) -> PathBuf {
        self.boundary.as_path().join(META_STORE_DIRNAME)
    }

    pub(crate) fn temp_index_dir(&self) -> PathBuf {
        self.boundary.as_path().join(TEMP_INDEX_DIRNAME)
    }

    pub(crate) fn meta_record_path(&self, id: &WorktreeId) -> PathBuf {
        self.meta_store_dir().join(format!("{}.json", id.as_str()))
    }

    pub(crate) fn save_meta_record(
        &self,
        record: &crate::ownership::WorktreeMetaRecord,
    ) -> Result<(), WorktreeError> {
        let mut normalized = record.clone();
        if let Ok(real_source) = canonicalize(&record.source_dir) {
            normalized.source_dir = real_source;
        }
        let encoded =
            serde_json::to_vec_pretty(&normalized).map_err(|err| WorktreeError::Metadata {
                operation: "serialize worktree provenance record",
                reason: err.to_string(),
            })?;
        let path = self.meta_record_path(&record.worktree_id);
        oms_platform_user::replace_public_file(&path, &encoded).map_err(|source| {
            WorktreeError::Io {
                operation: "write worktree provenance record",
                source,
            }
        })
    }

    pub(crate) fn load_meta_record(
        &self,
        id: &WorktreeId,
    ) -> Result<Option<crate::ownership::WorktreeMetaRecord>, WorktreeError> {
        let path = self.meta_record_path(id);
        let Some(record) = read_meta_record_file(&path)? else {
            return Ok(None);
        };
        if record.worktree_id != *id {
            return Err(WorktreeError::Metadata {
                operation: "validate worktree provenance record",
                reason: format!(
                    "provenance record worktree_id `{}` does not match `{}`",
                    record.worktree_id, id
                ),
            });
        }
        Ok(Some(record))
    }

    pub(crate) fn delete_meta_record(&self, id: &WorktreeId) {
        let path = self.meta_record_path(id);
        if fs::remove_file(path).is_err() {
            // Provenance file may already have been cleaned up.
        }
    }

    pub(crate) fn write_sandbox_sidecar(
        &self,
        base_dir: &Path,
        record: &crate::ownership::WorktreeMetaRecord,
    ) -> Result<(), WorktreeError> {
        self.save_meta_record(record)?;
        write_worktree_meta(base_dir, record)
    }

    /// Obtain the per-repository serialization mutex to prevent concurrent git mutations on the
    /// same repository from racing on HEAD, refs, or working tree files.
    pub(crate) fn repo_lock(&self, repo_path: &Path) -> Arc<AsyncMutex<()>> {
        let key = canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
        let mut map = self
            .repo_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ownership::WorktreeMetaRecord;

    #[test]
    fn load_meta_record_rejects_oversized_and_symlinked_provenance_files() {
        let tmp = tempfile::tempdir().unwrap();
        let manager = WorktreeManager::new(WorktreeConfig::new(tmp.path())).unwrap();

        // Positive control: normal provenance record loads cleanly.
        let valid_id = WorktreeId::parse("valid-wt").unwrap();
        let record = WorktreeMetaRecord {
            worktree_id: valid_id.clone(),
            kind: ManagedWorktreeKind::SnapshotSandbox,
            source_dir: tmp.path().to_path_buf(),
            branch: None,
            base_commit: None,
            baseline_tree: None,
            created_at_ms: 1,
            session_id: None,
            run_id: None,
            reflink_status: None,
        };
        let mut expected = record.clone();
        expected.source_dir = canonicalize(tmp.path()).unwrap();
        manager.save_meta_record(&record).unwrap();
        assert_eq!(manager.load_meta_record(&valid_id).unwrap(), Some(expected));

        // Oversized provenance record exceeding the bounded sidecar cap fails closed.
        let big_id = WorktreeId::parse("oversized-wt").unwrap();
        let big_path = manager.meta_record_path(&big_id);
        fs::write(&big_path, vec![b' '; 80 * 1024]).unwrap();
        assert!(matches!(
            manager.load_meta_record(&big_id),
            Err(WorktreeError::Io { .. })
        ));

        // Symlinked provenance record fails closed instead of following the link.
        #[cfg(unix)]
        {
            let target_file = tmp.path().join("outside-target.json");
            fs::write(&target_file, "{}").unwrap();
            let sym_id = WorktreeId::parse("symlink-wt").unwrap();
            let sym_path = manager.meta_record_path(&sym_id);
            std::os::unix::fs::symlink(&target_file, &sym_path).unwrap();
            assert!(matches!(
                manager.load_meta_record(&sym_id),
                Err(WorktreeError::Io { .. })
            ));
        }

        // Untrusted in-directory `.oms-worktree-meta.json` is never loaded as a fallback when
        // `.oms-meta/<id>.json` is absent.
        let forged_id = WorktreeId::parse("forged-in-dir").unwrap();
        let forged_dir = manager.worktree_root().join(forged_id.as_str());
        fs::create_dir_all(&forged_dir).unwrap();
        let forged_record = WorktreeMetaRecord {
            worktree_id: forged_id.clone(),
            kind: ManagedWorktreeKind::GitWorktree,
            source_dir: tmp.path().to_path_buf(),
            branch: None,
            base_commit: None,
            baseline_tree: None,
            created_at_ms: 2,
            session_id: None,
            run_id: None,
            reflink_status: None,
        };
        write_worktree_meta(&forged_dir, &forged_record).unwrap();
        assert_eq!(manager.load_meta_record(&forged_id).unwrap(), None);

        // Provenance record with mismatched `worktree_id` fails closed.
        let mismatch_id = WorktreeId::parse("mismatch-wt").unwrap();
        let mismatch_path = manager.meta_record_path(&mismatch_id);
        fs::write(&mismatch_path, serde_json::to_vec(&forged_record).unwrap()).unwrap();
        assert!(matches!(
            manager.load_meta_record(&mismatch_id),
            Err(WorktreeError::Metadata { .. })
        ));
    }
}
