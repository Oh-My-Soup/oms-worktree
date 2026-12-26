//! Pure-Rust confined `CoW` / reflink / snapshot workspace copier and bounded directory removal.
//!
//! Guarantees:
//! - `#![forbid(unsafe_code)]` across every platform.
//! - Uses `std::fs::copy` (which delegates to kernel `copy_file_range` on Linux, `fclonefileat` /
//!   `copyfile` on macOS APFS, and `CopyFileExW` on Windows) together with an explicit filesystem
//!   `CoW` capability probe so callers always know whether `CoW` reflinks succeeded or standard copy
//!   fallback was used.
//! - Enforces explicit bounds on recursion depth, entry count, per-file size, and total copied
//!   bytes BEFORE copying each file (`CS-36`, `CS-37`).
//! - Never follows symlinks during directory traversal; validates symlink targets against
//!   [`WorkspaceBoundary`] so escaping symlinks are refused fail-closed (`CS-34`).
//! - Excludes `.git` and `.env*` secret files by default (`R19`, `CS-54`).

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    ffi::OsStr,
    fs::{self, FileType},
    io,
    path::{Component, Path},
    time::Duration,
};

use oms_platform_fs_safe::{
    WorkspaceBoundary,
    names::{is_git_dir_name, is_portable_name, may_be_same_name, name_key},
};
use oms_platform_user::canonicalize;
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
use crate::{
    error::WorktreeError,
    types::{ReflinkStatus, SymlinkCopyPolicy},
};

/// Default maximum directory nesting depth during workspace snapshot copy (`CS-37`).
pub const DEFAULT_MAX_COPY_DEPTH: usize = 64;

/// Default maximum total filesystem entries copied in one snapshot (`CS-37`).
pub const DEFAULT_MAX_COPY_ENTRIES: usize = 50_000;

/// Default maximum size of a single regular file copied in one snapshot (`128 MiB`, `CS-37`).
pub const DEFAULT_MAX_COPY_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum total bytes copied in one snapshot (`1 GiB`, `CS-37`).
pub const DEFAULT_MAX_COPY_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

/// Bounds and filtering rules for [`copy_workspace_confined`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyLimits {
    /// Maximum directory recursion depth.
    pub max_depth: usize,
    /// Maximum total entries (files + directories + symlinks) copied.
    pub max_entries: usize,
    /// Maximum byte size of any single copied regular file.
    pub max_file_bytes: u64,
    /// Maximum cumulative copied bytes across the entire workspace.
    pub max_total_bytes: u64,
    /// Exclude `.git` entries so copied sandboxes never share parent Git metadata.
    pub exclude_git_dir: bool,
    /// Exclude `.env` and `.env.*` secret files (except `.env.example`/`.env.sample`/`.env.template`).
    pub exclude_dotenv: bool,
    /// Additional exact directory/file names to skip (e.g. `node_modules` or `target`).
    pub extra_excluded_names: Vec<String>,
    /// Policy controlling symlink handling inside the copied tree.
    pub symlink_policy: SymlinkCopyPolicy,
    /// When `true`, fail closed with [`WorktreeError::ReflinkUnavailable`] if the filesystem does
    /// not support true `CoW` reflinks. When `false` (default), gracefully falls back to portable
    /// bounded data copy and reports [`ReflinkStatus::FallbackCopy`].
    pub require_reflink: bool,
}

impl Default for CopyLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_COPY_DEPTH,
            max_entries: DEFAULT_MAX_COPY_ENTRIES,
            max_file_bytes: DEFAULT_MAX_COPY_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_COPY_TOTAL_BYTES,
            exclude_git_dir: true,
            exclude_dotenv: true,
            extra_excluded_names: Vec::new(),
            symlink_policy: SymlinkCopyPolicy::RecreateIntraWorkspace,
            require_reflink: false,
        }
    }
}

/// Statistics and `CoW` backend outcome of a confined workspace copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopySummary {
    /// Number of regular files copied.
    pub files_copied: usize,
    /// Number of subdirectories created.
    pub dirs_created: usize,
    /// Number of intra-workspace symlinks recreated.
    pub symlinks_recreated: usize,
    /// Number of entries skipped (excluded names, special files, or skipped symlinks).
    pub entries_skipped: usize,
    /// Total bytes copied across all regular files.
    pub bytes_copied: u64,
    /// Verified `CoW` reflink status or fallback reason.
    pub reflink_status: ReflinkStatus,
}

/// Copy `source_dir` into `dest_dir` (which must live strictly inside `worktree_boundary`),
/// probing `CoW`/reflink capability first and enforcing all [`CopyLimits`].
pub async fn copy_workspace_confined(
    source_dir: &Path,
    dest_dir: &Path,
    worktree_boundary: &WorkspaceBoundary,
    limits: &CopyLimits,
) -> Result<CopySummary, WorktreeError> {
    let canonical_source = canonicalize(source_dir).map_err(|source| WorktreeError::Io {
        operation: "canonicalize source workspace",
        source,
    })?;
    let source_meta = fs::metadata(&canonical_source).map_err(|source| WorktreeError::Io {
        operation: "stat source workspace",
        source,
    })?;
    if !source_meta.is_dir() {
        return Err(WorktreeError::InvalidInput {
            field: "source_dir",
            reason: "source path must be an existing directory".to_owned(),
        });
    }

    let contained_dest = worktree_boundary.resolve(dest_dir)?;
    if contained_dest.relative.as_os_str().is_empty() {
        return Err(WorktreeError::InvalidInput {
            field: "dest_dir",
            reason: "destination must be a subdirectory below worktree root".to_owned(),
        });
    }
    if contained_dest.absolute.starts_with(&canonical_source) {
        return Err(WorktreeError::InvalidInput {
            field: "dest_dir",
            reason: "destination worktree must not be nested inside source workspace".to_owned(),
        });
    }

    fs::create_dir_all(&contained_dest.absolute).map_err(|source| WorktreeError::Io {
        operation: "create snapshot destination directory",
        source,
    })?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let reflink_status =
        probe_reflink_support(&canonical_source, &contained_dest.absolute, limits).await;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let reflink_status = system::probe_reflink();
    if limits.require_reflink && !reflink_status.is_reflink() {
        let reason = reflink_status
            .fallback_reason()
            .unwrap_or("copy-on-write reflink not supported on target filesystem")
            .to_owned();
        let _cleanup = remove_dir_confined(&contained_dest.absolute, worktree_boundary);
        return Err(WorktreeError::ReflinkUnavailable { reason });
    }

    let source_boundary = WorkspaceBoundary::new(&canonical_source)?;
    let source_clone = canonical_source.clone();
    let dest_clone = contained_dest.absolute.clone();
    let limits_clone = limits.clone();
    let status_clone = reflink_status.clone();

    let copy_result = tokio::task::spawn_blocking(move || {
        let mut state = CopyState {
            source_root: &source_clone,
            source_boundary: &source_boundary,
            limits: &limits_clone,
            files_copied: 0,
            dirs_created: 0,
            symlinks_recreated: 0,
            entries_skipped: 0,
            bytes_copied: 0,
            total_entries: 0,
        };
        copy_dir_recursive(&source_clone, &dest_clone, 0, &mut state)?;
        Ok::<CopySummary, WorktreeError>(CopySummary {
            files_copied: state.files_copied,
            dirs_created: state.dirs_created,
            symlinks_recreated: state.symlinks_recreated,
            entries_skipped: state.entries_skipped,
            bytes_copied: state.bytes_copied,
            reflink_status: status_clone,
        })
    })
    .await
    .map_err(|err| WorktreeError::Metadata {
        operation: "join workspace copy task",
        reason: err.to_string(),
    })?;

    if copy_result.is_err() {
        let _cleanup = remove_dir_confined(&contained_dest.absolute, worktree_boundary);
    }
    copy_result
}

/// Remove `dir` recursively ONLY after proving it lives strictly inside `boundary` (and is not
/// `boundary` itself and is not a symlink). Clears read-only attributes on files before removal
/// so Windows can cleanly delete Git packfiles.
pub fn remove_dir_confined(dir: &Path, boundary: &WorkspaceBoundary) -> Result<(), WorktreeError> {
    let contained = boundary.resolve(dir)?;
    if contained.relative.as_os_str().is_empty() {
        return Err(WorktreeError::InvalidInput {
            field: "worktree_path",
            reason: "refusing to delete the confined worktree root itself".to_owned(),
        });
    }
    let meta = match fs::symlink_metadata(&contained.absolute) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(WorktreeError::Io {
                operation: "stat worktree directory before removal",
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(WorktreeError::SymlinkRejected {
            path: contained.absolute,
            reason: "refusing to recursively delete a symlinked worktree path".to_owned(),
        });
    }
    if !meta.is_dir() {
        fs::remove_file(&contained.absolute).map_err(|source| WorktreeError::Io {
            operation: "remove non-directory worktree entry",
            source,
        })?;
        return Ok(());
    }

    if fs::remove_dir_all(&contained.absolute).is_ok() {
        return Ok(());
    }

    // Clear read-only attributes (e.g. `.git/objects/pack/*.pack` on Windows) without following
    // symlinks, then retry boundedly for transient Windows AV/indexer locks.
    make_tree_writable_nofollow(&contained.absolute, 0);
    let mut last_err: Option<io::Error> = None;
    for attempt in 0u8..5 {
        match fs::remove_dir_all(&contained.absolute) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
    Err(WorktreeError::Io {
        operation: "remove confined worktree directory",
        source: last_err.unwrap_or_else(|| io::Error::other("remove_dir_all failed")),
    })
}

fn make_tree_writable_nofollow(dir: &Path, depth: usize) {
    if depth > DEFAULT_MAX_COPY_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            let perms = meta.permissions();
            if perms.readonly() {
                system::make_writable(&path, perms);
            }
        }
        if file_type.is_dir() {
            make_tree_writable_nofollow(&path, depth.saturating_add(1));
        }
    }
}

struct CopyState<'a> {
    source_root: &'a Path,
    source_boundary: &'a WorkspaceBoundary,
    limits: &'a CopyLimits,
    files_copied: usize,
    dirs_created: usize,
    symlinks_recreated: usize,
    entries_skipped: usize,
    bytes_copied: u64,
    total_entries: usize,
}

impl CopyState<'_> {
    fn account_entry(&mut self) -> Result<(), WorktreeError> {
        let next = self
            .total_entries
            .checked_add(1)
            .ok_or(WorktreeError::ArithmeticOverflow {
                context: "copied entry count",
            })?;
        if next > self.limits.max_entries {
            return Err(WorktreeError::LimitExceeded {
                resource: "workspace copy entries",
                actual: u64::try_from(next).unwrap_or(u64::MAX),
                limit: u64::try_from(self.limits.max_entries).unwrap_or(u64::MAX),
            });
        }
        self.total_entries = next;
        Ok(())
    }

    fn account_bytes(&mut self, file_bytes: u64) -> Result<(), WorktreeError> {
        if file_bytes > self.limits.max_file_bytes {
            return Err(WorktreeError::LimitExceeded {
                resource: "single copied file bytes",
                actual: file_bytes,
                limit: self.limits.max_file_bytes,
            });
        }
        let next_total =
            self.bytes_copied
                .checked_add(file_bytes)
                .ok_or(WorktreeError::ArithmeticOverflow {
                    context: "cumulative copied bytes",
                })?;
        if next_total > self.limits.max_total_bytes {
            return Err(WorktreeError::LimitExceeded {
                resource: "total copied workspace bytes",
                actual: next_total,
                limit: self.limits.max_total_bytes,
            });
        }
        self.bytes_copied = next_total;
        Ok(())
    }
}

fn copy_dir_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    state: &mut CopyState<'_>,
) -> Result<(), WorktreeError> {
    if depth > state.limits.max_depth {
        return Err(WorktreeError::LimitExceeded {
            resource: "workspace copy directory depth",
            actual: u64::try_from(depth).unwrap_or(u64::MAX),
            limit: u64::try_from(state.limits.max_depth).unwrap_or(u64::MAX),
        });
    }

    let read_dir = fs::read_dir(src_dir).map_err(|source| WorktreeError::Io {
        operation: "read source workspace directory",
        source,
    })?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| WorktreeError::Io {
            operation: "iterate source workspace directory",
            source,
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let file_name = entry.file_name();
        if should_skip_name(&file_name, state.limits) {
            state.entries_skipped = state.entries_skipped.saturating_add(1);
            continue;
        }
        let Some(name_str) = file_name.to_str() else {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_entry",
                reason: "encountered non-UTF-8 filename during workspace copy".to_owned(),
            });
        };
        if !is_portable_name(name_str) {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_entry",
                reason: format!("non-portable filename `{name_str}` in workspace"),
            });
        }

        let src_path = entry.path();
        let dst_path = dst_dir.join(&file_name);
        let file_type = entry.file_type().map_err(|source| WorktreeError::Io {
            operation: "read entry file_type",
            source,
        })?;

        if file_type.is_symlink() {
            handle_symlink(&src_path, &dst_path, file_type, state)?;
        } else if file_type.is_dir() {
            state.account_entry()?;
            fs::create_dir_all(&dst_path).map_err(|source| WorktreeError::Io {
                operation: "create destination subdirectory",
                source,
            })?;
            state.dirs_created = state.dirs_created.saturating_add(1);
            let next_depth = depth
                .checked_add(1)
                .ok_or(WorktreeError::ArithmeticOverflow {
                    context: "directory depth",
                })?;
            copy_dir_recursive(&src_path, &dst_path, next_depth, state)?;
        } else if file_type.is_file() {
            state.account_entry()?;
            let meta = fs::symlink_metadata(&src_path).map_err(|source| WorktreeError::Io {
                operation: "stat source regular file",
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                state.entries_skipped = state.entries_skipped.saturating_add(1);
                continue;
            }
            state.account_bytes(meta.len())?;
            fs::copy(&src_path, &dst_path).map_err(|source| WorktreeError::Io {
                operation: "copy workspace file",
                source,
            })?;
            state.files_copied = state.files_copied.saturating_add(1);
        } else {
            state.entries_skipped = state.entries_skipped.saturating_add(1);
        }
    }

    Ok(())
}

fn handle_symlink(
    src_path: &Path,
    dst_path: &Path,
    file_type: FileType,
    state: &mut CopyState<'_>,
) -> Result<(), WorktreeError> {
    match state.limits.symlink_policy {
        SymlinkCopyPolicy::RejectAny => Err(WorktreeError::SymlinkRejected {
            path: src_path.to_path_buf(),
            reason: "symlinks are disallowed by workspace copy policy".to_owned(),
        }),
        SymlinkCopyPolicy::Skip => {
            state.entries_skipped = state.entries_skipped.saturating_add(1);
            Ok(())
        }
        SymlinkCopyPolicy::RecreateIntraWorkspace => {
            let target = fs::read_link(src_path).map_err(|source| WorktreeError::Io {
                operation: "read workspace symlink target",
                source,
            })?;
            if target.as_os_str().is_empty() {
                return Err(WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: "symlink target must not be empty".to_owned(),
                });
            }
            if target.is_absolute()
                || target.has_root()
                || target
                    .components()
                    .any(|comp| matches!(comp, Component::RootDir | Component::Prefix(_)))
            {
                return Err(WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: "absolute symlink targets are rejected to preserve sandbox isolation"
                        .to_owned(),
                });
            }
            validate_relative_symlink_stays_inside_root(src_path, &target, state.source_root)?;

            let _resolved_check = state.source_boundary.resolve(src_path).map_err(|err| {
                WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: format!("symlink escapes or cannot resolve within source root: {err}"),
                }
            })?;
            let canonical_target =
                canonicalize(src_path).map_err(|err| WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: format!("cannot canonicalize symlink target: {err}"),
                })?;
            let Ok(relative_target) = canonical_target.strip_prefix(state.source_root) else {
                return Err(WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: "symlink target escapes source workspace root".to_owned(),
                });
            };
            if path_touches_excluded_name(&target, state.limits)
                || path_touches_excluded_name(relative_target, state.limits)
            {
                return Err(WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: "symlink targets an excluded path (such as `.git` or `.env`)"
                        .to_owned(),
                });
            }
            state.account_entry()?;
            system::recreate_symlink(&target, dst_path, file_type)?;
            state.symlinks_recreated = state.symlinks_recreated.saturating_add(1);
            Ok(())
        }
    }
}

fn validate_relative_symlink_stays_inside_root(
    src_path: &Path,
    target: &Path,
    source_root: &Path,
) -> Result<(), WorktreeError> {
    let Ok(src_rel) = src_path.strip_prefix(source_root) else {
        return Err(WorktreeError::SymlinkRejected {
            path: src_path.to_path_buf(),
            reason: "symlink path is outside source workspace root".to_owned(),
        });
    };
    let mut depth = src_rel
        .parent()
        .map_or(0usize, |parent| parent.components().count());
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => {
                depth = depth
                    .checked_add(1)
                    .ok_or(WorktreeError::ArithmeticOverflow {
                        context: "relative symlink depth",
                    })?;
            }
            Component::ParentDir => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return Err(WorktreeError::SymlinkRejected {
                        path: src_path.to_path_buf(),
                        reason: "relative symlink traverses above workspace root".to_owned(),
                    });
                };
                depth = next_depth;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorktreeError::SymlinkRejected {
                    path: src_path.to_path_buf(),
                    reason: "absolute symlink targets are rejected to preserve sandbox isolation"
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn path_touches_excluded_name(path: &Path, limits: &CopyLimits) -> bool {
    path.components().any(|comp| match comp {
        Component::Normal(name) => should_skip_name(name, limits),
        _ => false,
    })
}

fn should_skip_name(name: &OsStr, limits: &CopyLimits) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    if limits.exclude_git_dir && is_git_dir_name(text) {
        return true;
    }
    if limits.exclude_dotenv && is_dotenv_secret_name(text) {
        return true;
    }
    limits
        .extra_excluded_names
        .iter()
        .any(|excluded| may_be_same_name(excluded, text))
}

fn is_dotenv_secret_name(name: &str) -> bool {
    if may_be_same_name(name, ".env") {
        return true;
    }
    let stripped_windows = name
        .split(':')
        .next()
        .unwrap_or(name)
        .trim_end_matches(['.', ' ']);
    let key = name_key(stripped_windows);
    if key == ".env" {
        return true;
    }
    if key.starts_with(".env.") {
        // Keep the safe template allowlist strictly literal so alternate case, Unicode
        // normalization, or HFS+ invisible-character spellings cannot widen it.
        return !matches!(name, ".env.example" | ".env.sample" | ".env.template");
    }
    false
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
static NEXT_REFLINK_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Probe whether `source_dir` -> `dest_dir` supports OS copy-on-write reflinks without `unsafe`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn probe_reflink_support(
    source_dir: &Path,
    dest_dir: &Path,
    limits: &CopyLimits,
) -> ReflinkStatus {
    let mut visited_entries = 0usize;
    let sample_file = find_sample_regular_file(source_dir, limits, 0, &mut visited_entries);
    let seq = NEXT_REFLINK_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_dst = dest_dir.join(format!(".oms-reflink-probe-{}-{seq}", std::process::id()));

    let (probe_src, created_scratch) = if let Some(existing) = sample_file {
        (existing, false)
    } else {
        // Never create a same-filesystem scratch source inside `dest_dir` when `source_dir`
        // resides on a different device, as that would falsely report CoW support across devices.
        if !system::same_filesystem(source_dir, dest_dir) {
            return ReflinkStatus::FallbackCopy {
                reason: "source workspace has no regular files and resides on a different filesystem from destination".to_owned(),
            };
        }
        let scratch = dest_dir.join(format!(".oms-reflink-src-{}-{seq}", std::process::id()));
        if fs::write(&scratch, b"oms-reflink-probe\n").is_err() {
            return ReflinkStatus::FallbackCopy {
                reason: "could not create temporary probe file".to_owned(),
            };
        }
        (scratch, true)
    };

    let status = system::probe_reflink(&probe_src, &probe_dst).await;

    if fs::remove_file(&probe_dst).is_err() {
        // Probe destination may not exist if CoW cloning was refused.
    }
    if created_scratch && fs::remove_file(&probe_src).is_err() {
        // Best-effort cleanup of probe scratch file.
    }
    status
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn find_sample_regular_file(
    dir: &Path,
    limits: &CopyLimits,
    depth: usize,
    visited: &mut usize,
) -> Option<PathBuf> {
    if depth > limits.max_depth || *visited >= limits.max_entries {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        if *visited >= limits.max_entries {
            return None;
        }
        *visited = visited.saturating_add(1);
        if should_skip_name(&entry.file_name(), limits) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_file() {
            return Some(entry.path());
        }
        if file_type.is_dir() {
            if let Some(found) =
                find_sample_regular_file(&entry.path(), limits, depth.saturating_add(1), visited)
            {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_dotenv_and_extra_excluded_aliases_while_preserving_exact_example_templates() {
        assert!(is_dotenv_secret_name(".env"));
        assert!(is_dotenv_secret_name(".e\u{200d}nv"));
        assert!(is_dotenv_secret_name(".e\u{200c}nv"));
        assert!(is_dotenv_secret_name(".\u{feff}env"));
        assert!(is_dotenv_secret_name(".e\u{200d}nv.local"));
        assert!(is_dotenv_secret_name(".e\u{200d}nv.example"));
        assert!(is_dotenv_secret_name(".env.local"));
        assert!(is_dotenv_secret_name(".env.production"));
        assert!(is_dotenv_secret_name(".ENV.SECRET"));
        assert!(!is_dotenv_secret_name(".env.example"));
        assert!(!is_dotenv_secret_name(".env.sample"));
        assert!(!is_dotenv_secret_name(".env.template"));
        assert!(!is_dotenv_secret_name("env.txt"));

        let limits = CopyLimits {
            extra_excluded_names: vec!["secrets".to_owned(), "caf\u{e9}".to_owned()],
            ..CopyLimits::default()
        };
        assert!(should_skip_name(OsStr::new("SECRETS"), &limits));
        assert!(should_skip_name(OsStr::new("sec\u{200d}rets"), &limits));
        assert!(should_skip_name(OsStr::new("CAFE\u{301}"), &limits));
        assert!(!should_skip_name(OsStr::new("public"), &limits));
    }
}
