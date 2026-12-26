//! Windows platform helpers for confined workspace copying (`CS-46`).

use std::{
    fs::{self, FileType, Permissions},
    os::windows::fs::FileTypeExt as _,
    path::Path,
};

use crate::{error::WorktreeError, types::ReflinkStatus};

pub(super) fn make_writable(path: &Path, mut perms: Permissions) {
    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "Windows read-only attribute must be cleared before removing copied worktree files; Unix uses explicit 0o200 mode bits in unix.rs"
    )]
    perms.set_readonly(false);
    if fs::set_permissions(path, perms).is_err() {
        // Best-effort read-only attribute clearing prior to cleanup retry.
    }
}

pub(super) fn recreate_symlink(
    target: &Path,
    dst_path: &Path,
    file_type: FileType,
) -> Result<(), WorktreeError> {
    let res = if file_type.is_symlink_dir() {
        std::os::windows::fs::symlink_dir(target, dst_path)
    } else {
        std::os::windows::fs::symlink_file(target, dst_path)
    };
    res.map_err(|source| WorktreeError::Io {
        operation: "recreate windows symlink",
        source,
    })
}

pub(super) fn probe_reflink() -> ReflinkStatus {
    ReflinkStatus::FallbackCopy {
        reason: "using OS CopyFileExW / portable bounded copy fallback".to_owned(),
    }
}
