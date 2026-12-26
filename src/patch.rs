//! Unified diff patch capture types, path/digest safety validation, and apply reports.
//!
//! Before any captured patch is passed to `git apply --check` or `git apply`, this module:
//! 1. Verifies the patch byte size against explicit limits (`CS-37`).
//! 2. Recomputes and checks the SHA-256 [`ContentDigest`] (`CS-34` fail closed on tampering).
//! 3. Rejects raw NUL bytes, octal symlink-mode (`(mode & 0o170000) == 0o120000`) hunks, and
//!    existing symlinks along target paths unless explicitly allowed.
//! 4. Strictly tracks hunk line counts and binary patch stanzas, requires `diff --git` file
//!    headers, verifies `---`/`+++`/`rename`/`copy` paths match the active `diff --git` header,
//!    verifies every path uses canonical `a/`/`b/` prefixes, is a portable [`RelativeResourcePath`],
//!    never touches `.git` metadata (including `GIT~1` short-name aliases), and resolves strictly
//!    within the target [`WorkspaceBoundary`].

mod paths;
mod validate;

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use oms_contracts::{ContentDigest, RelativeResourcePath};
use oms_platform_fs_safe::WorkspaceBoundary;
use serde::{Deserialize, Serialize};

use self::validate::extract_and_validate_patch_paths;
use crate::{
    error::WorktreeError,
    types::{BranchName, CommitSha, IsolationRunId},
};

/// Default maximum unified patch size (`16 MiB`, `CS-37`).
pub const DEFAULT_MAX_PATCH_BYTES: usize = 16 * 1024 * 1024;

/// Hard ceiling on unified patch size (`64 MiB`, `CS-37`).
pub const HARD_MAX_PATCH_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct file paths allowed in a single captured patch (`CS-37`).
pub const MAX_PATCH_TOUCHED_FILES: usize = 10_000;

/// Options for capturing a unified diff patch from an isolated workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePatchOptions {
    /// Maximum unified diff byte length accepted (clamped to [`HARD_MAX_PATCH_BYTES`]).
    pub max_patch_bytes: usize,
    /// Optional artifact path where the captured patch should be atomically persisted.
    /// Must reside inside the confined worktree root when provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_artifact_path: Option<PathBuf>,
}

impl Default for CapturePatchOptions {
    fn default() -> Self {
        Self {
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
            write_artifact_path: None,
        }
    }
}

/// Unified patch captured from an isolated subagent workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedPatch {
    /// Subagent isolation run identifier.
    pub run_id: IsolationRunId,
    /// Full unified diff text (empty string when no changes were made).
    pub patch_text: String,
    /// SHA-256 integrity digest of `patch_text` (`CS-27`).
    pub digest: ContentDigest,
    /// Deterministically sorted, validated repo-relative paths touched by the patch.
    pub touched_files: Vec<RelativeResourcePath>,
    /// Byte length of `patch_text`.
    pub byte_len: usize,
    /// `true` when `patch_text` contains no diff hunks.
    pub is_empty: bool,
    /// Source repository base commit SHA when captured from a Git repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<CommitSha>,
    /// Optional path where the patch artifact was written on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<PathBuf>,
}

/// Options for capturing isolated workspace changes onto a named branch in the target repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureBranchOptions {
    /// Validated destination branch name (e.g. `oms/task/<run_id>`).
    pub branch_name: BranchName,
    /// Optional commit message (falls back to `Changes from isolated task <run_id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_message: Option<String>,
    /// Author/committer display name used for synthesized commits.
    pub author_name: String,
    /// Author/committer email used for synthesized commits.
    pub author_email: String,
    /// Whether an existing branch with the same name may be overwritten.
    pub force_overwrite: bool,
    /// Whether to retry synthetic index apply with `git apply --3way` if plain apply fails.
    pub allow_three_way: bool,
    /// Maximum unified diff byte length accepted during capture.
    pub max_patch_bytes: usize,
}

impl CaptureBranchOptions {
    /// Create branch capture options with safe deterministic defaults.
    pub fn new(branch_name: BranchName) -> Self {
        Self {
            branch_name,
            commit_message: None,
            author_name: "OMS Worktree".to_owned(),
            author_email: "oms-worktree@local".to_owned(),
            force_overwrite: false,
            allow_three_way: true,
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
        }
    }
}

/// Metadata describing a branch created or updated by [`crate::WorktreeManager::capture_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedBranch {
    /// Destination branch name in the target Git repository.
    pub branch_name: BranchName,
    /// Base commit SHA the branch was built on top of.
    pub base_commit: CommitSha,
    /// Newly created tip commit SHA pointed to by `refs/heads/<branch_name>`.
    pub head_commit: CommitSha,
    /// SHA-256 digest of the unified patch captured into this branch.
    pub patch_digest: ContentDigest,
    /// Validated repo-relative files modified by this branch.
    pub touched_files: Vec<RelativeResourcePath>,
    /// Number of commits synthesized or preserved on the branch.
    pub commit_count: usize,
}

/// Outcome of [`crate::WorktreeManager::capture_branch`] (`CS-83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CapturedBranchOutcome {
    /// Isolated workspace had no changes relative to its baseline; no branch was created.
    NoChanges,
    /// Isolated changes were committed onto the requested branch without touching the target
    /// repository's working tree.
    Committed(CapturedBranch),
}

/// Result of running a non-mutating `git apply --check` dry-run against a target workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PatchCheckOutcome {
    /// Patch is empty; nothing to apply.
    EmptyNoop,
    /// Patch passed `git apply --check` cleanly.
    Applicable {
        /// Validated target paths touched by the patch.
        touched_files: Vec<RelativeResourcePath>,
    },
    /// Reverse check succeeded while forward check failed (changes are already present).
    AlreadyApplied {
        /// Validated target paths touched by the patch.
        touched_files: Vec<RelativeResourcePath>,
    },
    /// Forward `git apply --check` failed; target working tree was not modified.
    Conflict {
        /// Redacted git diagnostic describing the mismatch.
        stderr: String,
    },
}

/// Options controlling [`crate::WorktreeManager::apply_captured_patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPatchOptions {
    /// When `true`, only runs validation and `git apply --check` without modifying target files.
    pub dry_run: bool,
    /// When `true`, detects an already-applied patch (`--reverse --check` succeeds while forward
    /// `--check` fails) and reports [`PatchApplyStatus::AlreadyApplied`] as an idempotent no-op.
    pub check_idempotent: bool,
    /// Maximum patch size accepted before rejecting fail-closed.
    pub max_patch_bytes: usize,
    /// When `false` (default), rejects patches that introduce or modify Git symlinks (`mode 120000`).
    pub allow_symlink_patches: bool,
}

impl Default for ApplyPatchOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            check_idempotent: true,
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
            allow_symlink_patches: false,
        }
    }
}

/// Terminal status of [`crate::WorktreeManager::apply_captured_patch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchApplyStatus {
    /// Patch was empty; nothing was changed.
    EmptyNoop,
    /// Dry-run `git apply --check` passed; target tree was intentionally left unmodified.
    DryRunPassed,
    /// Patch was already present in the target tree (idempotent no-op).
    AlreadyApplied,
    /// Patch passed `git apply --check` and was cleanly applied to the target tree.
    Applied,
}

/// Structured report returned by [`crate::WorktreeManager::apply_captured_patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPatchReport {
    /// Apply outcome status.
    pub status: PatchApplyStatus,
    /// Verified SHA-256 digest of the patch payload.
    pub digest: ContentDigest,
    /// Validated target paths touched by the patch.
    pub touched_files: Vec<RelativeResourcePath>,
    /// Always `true` when non-empty, confirming `git apply --check` ran before any mutation.
    pub dry_run_checked: bool,
}

/// Build a [`CapturedPatch`] from raw unified diff text, validating every extracted target path.
pub(crate) fn build_captured_patch(
    run_id: IsolationRunId,
    patch_text: String,
    base_commit: Option<CommitSha>,
    max_patch_bytes: usize,
    allow_symlink_patches: bool,
) -> Result<CapturedPatch, WorktreeError> {
    let effective_limit = max_patch_bytes.min(HARD_MAX_PATCH_BYTES);
    if patch_text.len() > effective_limit {
        return Err(WorktreeError::LimitExceeded {
            resource: "captured patch bytes",
            actual: u64::try_from(patch_text.len()).unwrap_or(u64::MAX),
            limit: u64::try_from(effective_limit).unwrap_or(u64::MAX),
        });
    }
    let is_empty = patch_text.trim().is_empty();
    let touched_files = if is_empty {
        Vec::new()
    } else {
        extract_and_validate_patch_paths(&patch_text, allow_symlink_patches)?
    };
    let digest = ContentDigest::sha256_of(patch_text.as_bytes());
    let byte_len = patch_text.len();

    Ok(CapturedPatch {
        run_id,
        patch_text,
        digest,
        touched_files,
        byte_len,
        is_empty,
        base_commit,
        artifact_path: None,
    })
}

/// Re-verify a [`CapturedPatch`]'s digest, bounds, symlink policy, and target boundary containment
/// before running `git apply --check` or `git apply` (`CS-34`).
pub(crate) fn validate_patch_for_target(
    patch: &CapturedPatch,
    target_boundary: &WorkspaceBoundary,
    max_patch_bytes: usize,
    allow_symlink_patches: bool,
) -> Result<Vec<RelativeResourcePath>, WorktreeError> {
    let effective_limit = max_patch_bytes.min(HARD_MAX_PATCH_BYTES);
    if patch.patch_text.len() > effective_limit || patch.byte_len != patch.patch_text.len() {
        return Err(WorktreeError::InvalidPatch {
            reason: "patch byte length mismatch or exceeds configured limit".to_owned(),
        });
    }
    let actual_digest = ContentDigest::sha256_of(patch.patch_text.as_bytes());
    if actual_digest != patch.digest {
        return Err(WorktreeError::InvalidPatch {
            reason: format!(
                "patch SHA-256 digest mismatch (expected {}, got {})",
                patch.digest.as_hex(),
                actual_digest.as_hex()
            ),
        });
    }
    if patch.patch_text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let validated_paths =
        extract_and_validate_patch_paths(&patch.patch_text, allow_symlink_patches)?;
    for rel in &validated_paths {
        let contained = target_boundary.resolve(Path::new(rel.as_str()))?;
        if !allow_symlink_patches {
            reject_existing_symlink_components(
                target_boundary.as_path(),
                &contained.relative,
                rel.as_str(),
            )?;
        }
    }
    Ok(validated_paths)
}

/// Reject any existing symlink at the patch target path or any ancestor strictly below `root`.
fn reject_existing_symlink_components(
    root: &Path,
    relative: &Path,
    display_path: &str,
) -> Result<(), WorktreeError> {
    let mut cursor = root.to_path_buf();
    for component in relative.components() {
        cursor.push(component);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WorktreeError::InvalidPatch {
                        reason: format!(
                            "patch targets or traverses existing symlink `{display_path}` while symlink patches are disallowed"
                        ),
                    });
                }
                if !meta.is_dir() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(WorktreeError::Io {
                    operation: "inspect patch target path for symlinks",
                    source,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_normal_multi_file_patch_and_detects_digest_tampering() {
        let patch_text = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1,2 @@
 pub fn ok() {}
+pub fn added() {}
diff --git a/docs/new file.md b/docs/new file.md
new file mode 100644
--- /dev/null
+++ b/docs/new file.md
@@ -0,0 +1 @@
+# Hello
";
        let run_id = IsolationRunId::parse("agent-alpha").unwrap();
        let mut captured = build_captured_patch(
            run_id,
            patch_text.to_owned(),
            None,
            DEFAULT_MAX_PATCH_BYTES,
            false,
        )
        .unwrap();
        assert_eq!(captured.touched_files.len(), 2);
        assert_eq!(captured.touched_files[0].as_str(), "docs/new file.md");
        assert_eq!(captured.touched_files[1].as_str(), "src/lib.rs");

        // Tampering with patch_text must fail digest verification.
        captured.patch_text.push_str("# tampered\n");
        let temp = tempfile::tempdir().unwrap();
        let boundary = WorkspaceBoundary::new(temp.path()).unwrap();
        assert!(
            validate_patch_for_target(&captured, &boundary, DEFAULT_MAX_PATCH_BYTES, false)
                .is_err()
        );
    }
}
