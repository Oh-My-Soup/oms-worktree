//! Strict sanitization and validation for branch names, git refs, slugs, and patch paths.
//!
//! Defends against:
//! - Git option/flag injection (any leading `-` in branch names, refs, slugs, or run IDs)
//! - Path traversal (`..`, `.`, `\`, leading `/`, NUL bytes, control characters)
//! - `.git` metadata clobbering in patches (case-insensitive via `oms-platform-fs-safe`)
//! - Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1..9`, `LPT1..9`), trailing
//!   dots/spaces, and alternate data streams (`:`)

use std::path::Path;

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::names::{is_git_dir_name, is_portable_name, may_be_same_name};
use sha2::{Digest, Sha256};

use crate::{
    error::WorktreeError,
    types::{
        BranchName, MAX_BRANCH_NAME_LEN, MAX_GIT_REF_LEN, MAX_ISOLATION_RUN_ID_LEN,
        MAX_WORKTREE_ID_LEN, MAX_WORKTREE_SLUG_LEN, WorktreeSlug,
    },
};

/// Reject empty strings, leading `-` (git-flag injection), NUL, and ASCII control characters.
pub fn validate_git_flag_safe(value: &str, field: &'static str) -> Result<(), WorktreeError> {
    if value.is_empty() {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    if value.starts_with('-') {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not start with `-` (git flag injection rejected)".to_owned(),
        });
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

/// Validate a single-component portable directory segment (used by `WorktreeId`, `WorktreeSlug`,
/// and `IsolationRunId`).
fn validate_single_segment(
    raw: &str,
    field: &'static str,
    max_len: usize,
) -> Result<String, WorktreeError> {
    validate_git_flag_safe(raw, field)?;
    if raw.len() > max_len {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: format!("length {} exceeds maximum {max_len}", raw.len()),
        });
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not contain `.` or `..` traversal sequences".to_owned(),
        });
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not contain path separators".to_owned(),
        });
    }
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must contain only ASCII letters, digits, `.`, `_`, or `-`".to_owned(),
        });
    }
    if raw.starts_with('.') {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "must not start with `.`".to_owned(),
        });
    }
    if !is_portable_name(raw) {
        return Err(WorktreeError::InvalidInput {
            field,
            reason: "is a reserved or non-portable filename".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_worktree_id(raw: &str) -> Result<String, WorktreeError> {
    validate_single_segment(raw, "worktree_id", MAX_WORKTREE_ID_LEN)
}

pub(crate) fn validate_worktree_slug(raw: &str) -> Result<String, WorktreeError> {
    validate_single_segment(raw, "worktree_slug", MAX_WORKTREE_SLUG_LEN)
}

pub(crate) fn validate_isolation_run_id(raw: &str) -> Result<String, WorktreeError> {
    validate_single_segment(raw, "isolation_run_id", MAX_ISOLATION_RUN_ID_LEN)
}

/// Validate a Git branch name according to `git-check-ref-format` plus OMS security rules.
pub(crate) fn validate_branch_name(raw: &str) -> Result<String, WorktreeError> {
    validate_git_flag_safe(raw, "branch_name")?;
    if raw.len() > MAX_BRANCH_NAME_LEN {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: format!("length {} exceeds maximum {MAX_BRANCH_NAME_LEN}", raw.len()),
        });
    }
    if raw == "@" || raw.contains("@{") {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "must not be `@` or contain `@{`".to_owned(),
        });
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "must not start/end with `/` or contain empty path segments `//`".to_owned(),
        });
    }
    if raw.contains('\\') {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "must not contain backslashes `\\`".to_owned(),
        });
    }
    if raw.contains("..") {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "must not contain `..`".to_owned(),
        });
    }
    if raw.ends_with('.') {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "must not end with `.`".to_owned(),
        });
    }
    if raw
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "contains forbidden git ref characters or whitespace".to_owned(),
        });
    }
    for segment in raw.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.starts_with('.')
            || segment.starts_with('-')
            || Path::new(segment)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
            || !is_portable_name(segment)
        {
            return Err(WorktreeError::InvalidInput {
                field: "branch_name",
                reason: format!("invalid branch path segment `{segment}`"),
            });
        }
    }
    if may_be_same_name(raw, "HEAD") {
        return Err(WorktreeError::InvalidInput {
            field: "branch_name",
            reason: "branch name must not be `HEAD`".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

/// Validate a Git commit-ish / revision argument safely.
pub(crate) fn validate_git_ref(raw: &str) -> Result<String, WorktreeError> {
    validate_git_flag_safe(raw, "git_ref")?;
    if raw.len() > MAX_GIT_REF_LEN {
        return Err(WorktreeError::InvalidInput {
            field: "git_ref",
            reason: format!("length {} exceeds maximum {MAX_GIT_REF_LEN}", raw.len()),
        });
    }
    if raw.contains("..") || raw.contains('\\') || raw.contains("@{") {
        return Err(WorktreeError::InvalidInput {
            field: "git_ref",
            reason: "must not contain `..`, `\\`, or `@{`".to_owned(),
        });
    }
    if raw.chars().any(|ch| {
        ch.is_whitespace() || matches!(ch, ':' | '?' | '*' | '[' | ';' | '|' | '&' | '$' | '`')
    }) {
        return Err(WorktreeError::InvalidInput {
            field: "git_ref",
            reason: "contains forbidden characters or whitespace".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

/// Validate a 40-char SHA-1 or 64-char SHA-256 lowercase hexadecimal Git object ID.
pub(crate) fn validate_commit_sha(raw: &str) -> Result<String, WorktreeError> {
    let trimmed = raw.trim();
    if trimmed.len() != 40 && trimmed.len() != 64 {
        return Err(WorktreeError::InvalidInput {
            field: "commit_sha",
            reason: format!("expected 40 or 64 hex chars, got {}", trimmed.len()),
        });
    }
    if !trimmed
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(WorktreeError::InvalidInput {
            field: "commit_sha",
            reason: "must contain only lowercase hex characters [0-9a-f]".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Deterministically sanitize a validated [`BranchName`] into a safe single-segment
/// [`WorktreeSlug`] for naming directories under the confined worktree root.
pub fn sanitize_branch_to_slug(branch: &BranchName) -> Result<WorktreeSlug, WorktreeError> {
    sanitize_raw_slug(branch.as_str())
}

/// Sanitize arbitrary label text into a safe single-segment [`WorktreeSlug`].
///
/// Rejects inputs that explicitly attempt leading `-` flag injection or `..` traversal rather
/// than silently rewriting hostile inputs (`CS-34` fail closed).
pub fn sanitize_raw_slug(raw: &str) -> Result<WorktreeSlug, WorktreeError> {
    validate_git_flag_safe(raw, "worktree_slug")?;
    if raw.contains("..") || raw.contains('\\') {
        return Err(WorktreeError::InvalidInput {
            field: "worktree_slug",
            reason: "path traversal sequences (`..` or `\\`) are forbidden".to_owned(),
        });
    }
    let mut sanitized = String::with_capacity(raw.len().min(MAX_WORKTREE_SLUG_LEN));
    let mut last_was_dash = false;
    for ch in raw.chars() {
        if sanitized.len() >= MAX_WORKTREE_SLUG_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            sanitized.push(ch);
            last_was_dash = false;
        } else if !last_was_dash && !sanitized.is_empty() {
            sanitized.push('-');
            last_was_dash = true;
        }
    }
    while sanitized.ends_with('-') || sanitized.ends_with('.') {
        sanitized.pop();
    }
    if sanitized.is_empty() || !is_portable_name(&sanitized) {
        return Err(WorktreeError::InvalidInput {
            field: "worktree_slug",
            reason: "sanitized slug is empty or reserved".to_owned(),
        });
    }
    WorktreeSlug::parse(sanitized)
}

/// Validate a repo-relative path extracted from a unified diff patch.
///
/// Enforces [`RelativeResourcePath`] syntax, portable cross-platform segment names, and refuses
/// any path targeting `.git` metadata (case-insensitively) so an untrusted patch cannot overwrite
/// `.git/config` or `.git/hooks`.
pub fn validate_patch_relative_path(raw: &str) -> Result<RelativeResourcePath, WorktreeError> {
    if raw.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "patch target path must not be empty".to_owned(),
        });
    }
    let relative = RelativeResourcePath::parse(raw).map_err(|err| WorktreeError::InvalidPatch {
        reason: format!("unsafe patch path `{raw}`: {err}"),
    })?;
    for segment in relative.segments() {
        if is_git_dir_name(segment) {
            return Err(WorktreeError::InvalidPatch {
                reason: format!("patch must not modify `.git` metadata path `{raw}`"),
            });
        }
        if !is_portable_name(segment) {
            return Err(WorktreeError::InvalidPatch {
                reason: format!("patch path `{raw}` contains non-portable segment `{segment}`"),
            });
        }
    }
    Ok(relative)
}

/// Compute a deterministic 12-hex-character SHA-256 prefix for a canonicalized path.
///
/// Used to namespace worktree directory names across repositories without collisions.
pub fn hash_path_prefix(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        use std::fmt::Write as _;
        if write!(&mut out, "{byte:02x}").is_err() {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CommitSha, GitRef, IsolationRunId, WorktreeId};

    #[test]
    fn rejects_git_flag_injection_across_all_ref_and_id_types() {
        for hostile in [
            "-b",
            "--upload-pack=evil",
            "--force",
            "-n",
            "--exec=sh",
            "-",
            "feat/-hidden",
        ] {
            assert!(
                BranchName::parse(hostile).is_err(),
                "branch accepted hostile `{hostile}`"
            );
        }
        for hostile in ["-b", "--force", "--exec=evil", "-n"] {
            assert!(
                GitRef::parse(hostile).is_err(),
                "git_ref accepted hostile `{hostile}`"
            );
            assert!(
                WorktreeSlug::parse(hostile).is_err(),
                "slug accepted hostile `{hostile}`"
            );
            assert!(
                WorktreeId::parse(hostile).is_err(),
                "id accepted hostile `{hostile}`"
            );
            assert!(
                IsolationRunId::parse(hostile).is_err(),
                "run_id accepted hostile `{hostile}`"
            );
            assert!(
                sanitize_raw_slug(hostile).is_err(),
                "sanitize_raw_slug accepted hostile `{hostile}`"
            );
        }
    }

    #[test]
    fn rejects_path_traversal_and_reserved_names_while_accepting_valid_names() {
        assert!(BranchName::parse("feat/worktree-engine").is_ok());
        assert!(BranchName::parse("wt/20261225-010203").is_ok());
        assert_eq!(
            sanitize_branch_to_slug(&BranchName::parse("feat/worktree-engine").unwrap())
                .unwrap()
                .as_str(),
            "feat-worktree-engine"
        );

        for bad_branch in [
            "",
            "../escape",
            "a/../b",
            "a..b",
            "foo\\bar",
            "foo\0bar",
            "/leading",
            "trailing/",
            "a//b",
            "branch.lock",
            "bad~1",
            "bad^2",
            "bad:ref",
            "bad@{0}",
            "@",
            "HEAD",
            "head",
            "CON",
            "feat/NUL",
            "bad.",
            ".hidden",
        ] {
            assert!(
                BranchName::parse(bad_branch).is_err(),
                "branch unexpectedly accepted `{bad_branch}`"
            );
        }

        for bad_slug in ["..", ".", "a/b", "a\\b", "../x", ".secret", "NUL", "CON"] {
            assert!(
                WorktreeSlug::parse(bad_slug).is_err(),
                "slug unexpectedly accepted `{bad_slug}`"
            );
        }
    }

    #[test]
    fn patch_path_validator_blocks_dot_git_and_traversal_while_allowing_normal_paths() {
        assert_eq!(
            validate_patch_relative_path("src/manager/lifecycle.rs")
                .unwrap()
                .as_str(),
            "src/manager/lifecycle.rs"
        );
        for hostile in [
            "",
            "/etc/passwd",
            "../escape.txt",
            "src/../../escape.txt",
            ".git/config",
            ".GIT/hooks/post-checkout",
            "GIT~1/config",
            "git~12/hooks/post-checkout",
            ".g\u{200d}it/config",
            "nested/.git/hooks/pre-commit",
            "nested/GIT~1/config",
            "a\\b.txt",
            "a\0b.txt",
            "NUL",
        ] {
            assert!(
                validate_patch_relative_path(hostile).is_err(),
                "patch path unexpectedly accepted `{hostile}`"
            );
        }
    }

    #[test]
    fn commit_sha_validates_sha1_and_sha256_lengths_and_lowercase_hex() {
        assert!(CommitSha::parse("0123456789abcdef0123456789abcdef01234567").is_ok());
        assert!(
            CommitSha::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .is_ok()
        );
        assert!(CommitSha::parse("0123456789ABCDEF0123456789abcdef01234567").is_err());
        assert!(CommitSha::parse("deadbeef").is_err());
    }
}
