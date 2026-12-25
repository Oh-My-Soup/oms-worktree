//! Unified diff patch capture types, path/digest safety validation, and apply reports.
//!
//! Before any captured patch is passed to `git apply --check` or `git apply`, this module:
//! 1. Verifies the patch byte size against explicit limits (`CS-37`).
//! 2. Recomputes and checks the SHA-256 [`ContentDigest`] (`CS-34` fail closed on tampering).
//! 3. Rejects raw NUL bytes and symlink-mode (`120000`) hunks unless explicitly allowed.
//! 4. Parses every file path referenced by `diff --git`, `---`, `+++`, `rename from/to`, and
//!    `copy from/to`, verifying that every path is a portable [`RelativeResourcePath`], never
//!    touches `.git` metadata, and resolves strictly within the target [`WorkspaceBoundary`].

use std::{collections::BTreeSet, path::PathBuf};

use oms_contracts::{ContentDigest, RelativeResourcePath};
use oms_platform_fs_safe::WorkspaceBoundary;
use serde::{Deserialize, Serialize};

use crate::{
    error::WorktreeError,
    sanitize::validate_patch_relative_path,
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
        let _contained = target_boundary.resolve(std::path::Path::new(rel.as_str()))?;
    }
    Ok(validated_paths)
}

/// Extract and validate every touched path from unified diff headers.
pub(crate) fn extract_and_validate_patch_paths(
    patch_text: &str,
    allow_symlink_patches: bool,
) -> Result<Vec<RelativeResourcePath>, WorktreeError> {
    if patch_text.bytes().any(|byte| byte == 0) {
        return Err(WorktreeError::InvalidPatch {
            reason: "patch payload must not contain NUL bytes".to_owned(),
        });
    }

    let mut paths = BTreeSet::new();
    let mut in_hunk_body = false;
    let mut saw_header = false;

    for raw_line in patch_text.lines() {
        let line = raw_line.trim_end_matches('\r');

        if let Some(rest) = line.strip_prefix("diff --git ") {
            saw_header = true;
            in_hunk_body = false;
            let (left, right) = parse_diff_git_paths(rest)?;
            insert_validated_path(&mut paths, &left)?;
            insert_validated_path(&mut paths, &right)?;
            continue;
        }
        if line.starts_with("@@ ") {
            in_hunk_body = true;
            continue;
        }
        if in_hunk_body {
            // Hunk context/added/removed lines start with ' ', '+', '-', or '\'.
            if !line.is_empty()
                && !matches!(
                    line.as_bytes().first().copied(),
                    Some(b' ' | b'+' | b'-' | b'\\')
                )
            {
                in_hunk_body = false;
            } else {
                continue;
            }
        }

        if !allow_symlink_patches
            && matches!(
                line,
                "new file mode 120000"
                    | "deleted file mode 120000"
                    | "old mode 120000"
                    | "new mode 120000"
            )
        {
            return Err(WorktreeError::InvalidPatch {
                reason: "patches creating or modifying symlinks (mode 120000) are rejected"
                    .to_owned(),
            });
        }

        if let Some(path_token) = line.strip_prefix("--- ") {
            saw_header = true;
            if let Some(stripped) = strip_diff_prefix(path_token, "a/")? {
                insert_validated_path(&mut paths, &stripped)?;
            }
        } else if let Some(path_token) = line.strip_prefix("+++ ") {
            saw_header = true;
            if let Some(stripped) = strip_diff_prefix(path_token, "b/")? {
                insert_validated_path(&mut paths, &stripped)?;
            }
        } else if let Some(path_token) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            saw_header = true;
            let unquoted = unquote_git_path(path_token.trim())?;
            insert_validated_path(&mut paths, &unquoted)?;
        }
    }

    if !saw_header || paths.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "non-empty patch contained no recognizable unified diff file headers"
                .to_owned(),
        });
    }

    Ok(paths.into_iter().collect())
}

fn insert_validated_path(
    set: &mut BTreeSet<RelativeResourcePath>,
    raw: &str,
) -> Result<(), WorktreeError> {
    let validated = validate_patch_relative_path(raw)?;
    if !set.contains(&validated) && set.len() >= MAX_PATCH_TOUCHED_FILES {
        return Err(WorktreeError::LimitExceeded {
            resource: "patch touched files",
            actual: u64::try_from(set.len().saturating_add(1)).unwrap_or(u64::MAX),
            limit: u64::try_from(MAX_PATCH_TOUCHED_FILES).unwrap_or(u64::MAX),
        });
    }
    set.insert(validated);
    Ok(())
}

fn strip_diff_prefix(
    raw_token: &str,
    expected_prefix: &str,
) -> Result<Option<String>, WorktreeError> {
    // Strip optional trailing tab timestamp on non-git unified diffs.
    let token = raw_token.split('\t').next().unwrap_or(raw_token).trim();
    if token == "/dev/null" {
        return Ok(None);
    }
    let unquoted = unquote_git_path(token)?;
    if let Some(stripped) = unquoted.strip_prefix(expected_prefix) {
        Ok(Some(stripped.to_owned()))
    } else {
        Ok(Some(unquoted))
    }
}

fn parse_diff_git_paths(rest: &str) -> Result<(String, String), WorktreeError> {
    let (first_raw, remainder) = split_next_git_path_token(rest)?;
    let (second_raw, trailing) = split_next_git_path_token(remainder)?;
    if !trailing.trim().is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `diff --git` header with extra trailing tokens".to_owned(),
        });
    }
    let first = unquote_git_path(first_raw)?;
    let second = unquote_git_path(second_raw)?;
    let left = first
        .strip_prefix("a/")
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("`diff --git` source path `{first}` missing `a/` prefix"),
        })?
        .to_owned();
    let right = second
        .strip_prefix("b/")
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("`diff --git` destination path `{second}` missing `b/` prefix"),
        })?
        .to_owned();
    Ok((left, right))
}

fn split_next_git_path_token(input: &str) -> Result<(&str, &str), WorktreeError> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "unexpected end of `diff --git` header".to_owned(),
        });
    }
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                let end = idx
                    .checked_add(1)
                    .ok_or(WorktreeError::ArithmeticOverflow {
                        context: "quoted path end index",
                    })?;
                let token = trimmed
                    .get(..end)
                    .ok_or_else(|| WorktreeError::InvalidPatch {
                        reason: "invalid quoted path boundary".to_owned(),
                    })?;
                let rest = trimmed.get(end..).unwrap_or("");
                return Ok((token, rest));
            }
        }
        return Err(WorktreeError::InvalidPatch {
            reason: "unterminated quoted path in `diff --git` header".to_owned(),
        });
    }
    if let Some(space_idx) = trimmed.find(" b/") {
        let token = trimmed.get(..space_idx).unwrap_or(trimmed);
        let rest = trimmed.get(space_idx..).unwrap_or("");
        Ok((token, rest))
    } else if let Some(space_idx) = trimmed.find(" \"b/") {
        let token = trimmed.get(..space_idx).unwrap_or(trimmed);
        let rest = trimmed.get(space_idx..).unwrap_or("");
        Ok((token, rest))
    } else {
        Ok((trimmed, ""))
    }
}

fn unquote_git_path(token: &str) -> Result<String, WorktreeError> {
    if !token.starts_with('"') {
        return Ok(token.to_owned());
    }
    let inner = token
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: "malformed quoted path in diff header".to_owned(),
        })?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            _ => {
                return Err(WorktreeError::InvalidPatch {
                    reason: "unsupported escape sequence in quoted patch path".to_owned(),
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_patch_targeting_dot_git_traversal_or_symlink_mode() {
        let dot_git_patch = "\
diff --git a/.git/config b/.git/config
--- a/.git/config
+++ b/.git/config
@@ -1 +1 @@
-a
+b
";
        assert!(extract_and_validate_patch_paths(dot_git_patch, false).is_err());

        let traversal_patch = "\
diff --git a/../escape.txt b/../escape.txt
--- a/../escape.txt
+++ b/../escape.txt
@@ -1 +1 @@
-a
+b
";
        assert!(extract_and_validate_patch_paths(traversal_patch, false).is_err());

        let symlink_patch = "\
diff --git a/evil_link b/evil_link
new file mode 120000
--- /dev/null
+++ b/evil_link
@@ -0,0 +1 @@
+/etc/passwd
";
        assert!(extract_and_validate_patch_paths(symlink_patch, false).is_err());
    }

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
