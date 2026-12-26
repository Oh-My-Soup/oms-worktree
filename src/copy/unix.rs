//! Unix platform helpers for confined workspace copying and `CoW` reflink probing (`CS-46`).

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{ffi::OsStr, os::unix::fs::MetadataExt as _, time::Duration};
use std::{
    fs::{self, FileType, Permissions},
    os::unix::fs::PermissionsExt as _,
    path::Path,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use oms_confinement::{
    CaptureEnd, StdioConfig, capture_output, default_search_path, spawn_clean_env,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::types::CopyMechanism;
use crate::{error::WorktreeError, types::ReflinkStatus};

/// Timeout for the one-shot OS `CoW`/reflink capability probe (`CS-37`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
const REFLINK_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Bounded output capture limit for the `CoW` probe (`CS-37`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
const REFLINK_PROBE_MAX_OUTPUT_BYTES: usize = 8 * 1024;

pub(super) fn make_writable(path: &Path, mut perms: Permissions) {
    let mode = perms.mode() | 0o200;
    perms.set_mode(mode);
    if fs::set_permissions(path, perms).is_err() {
        // Best-effort permission relaxation prior to cleanup retry.
    }
}

pub(super) fn recreate_symlink(
    target: &Path,
    dst_path: &Path,
    _file_type: FileType,
) -> Result<(), WorktreeError> {
    std::os::unix::fs::symlink(target, dst_path).map_err(|source| WorktreeError::Io {
        operation: "recreate unix symlink",
        source,
    })
}

#[cfg(target_os = "linux")]
pub(super) async fn probe_reflink(src: &Path, dst: &Path) -> ReflinkStatus {
    let cp_path = [Path::new("/usr/bin/cp"), Path::new("/bin/cp")]
        .into_iter()
        .find(|candidate| candidate.is_file());
    let Some(cp_bin) = cp_path else {
        return ReflinkStatus::FallbackCopy {
            reason: "system `cp` binary not found for reflink probe".to_owned(),
        };
    };
    run_cp_probe(
        cp_bin,
        [
            OsStr::new("--reflink=always"),
            OsStr::new("--"),
            src.as_os_str(),
            dst.as_os_str(),
        ],
        "filesystem does not support Linux FICLONE reflinks",
    )
    .await
}

#[cfg(target_os = "macos")]
pub(super) async fn probe_reflink(src: &Path, dst: &Path) -> ReflinkStatus {
    let cp_bin = Path::new("/bin/cp");
    if !cp_bin.is_file() {
        return ReflinkStatus::FallbackCopy {
            reason: "`/bin/cp` not found for APFS clonefile probe".to_owned(),
        };
    }
    run_cp_probe(
        cp_bin,
        [
            OsStr::new("-c"),
            OsStr::new("--"),
            src.as_os_str(),
            dst.as_os_str(),
        ],
        "filesystem does not support APFS clonefile",
    )
    .await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn same_filesystem(first: &Path, second: &Path) -> bool {
    let Ok(first_meta) = fs::metadata(first) else {
        return false;
    };
    let Ok(second_meta) = fs::metadata(second) else {
        return false;
    };
    first_meta.dev() == second_meta.dev()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn probe_reflink() -> ReflinkStatus {
    ReflinkStatus::FallbackCopy {
        reason: "CoW reflink probe unavailable on this Unix target; using portable copy".to_owned(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn run_cp_probe(cp_bin: &Path, args: [&OsStr; 4], default_reason: &str) -> ReflinkStatus {
    let env_pairs = vec![("PATH".to_owned(), default_search_path())];
    let Ok(tree) = spawn_clean_env(
        cp_bin,
        args,
        None,
        &env_pairs,
        StdioConfig::NullStdinPipedOutputs,
    ) else {
        return ReflinkStatus::FallbackCopy {
            reason: "failed to spawn OS reflink probe".to_owned(),
        };
    };
    match capture_output(
        tree,
        REFLINK_PROBE_TIMEOUT,
        REFLINK_PROBE_MAX_OUTPUT_BYTES,
        std::future::pending(),
    )
    .await
    {
        Ok(captured) if matches!(captured.end, CaptureEnd::Exited { status, .. } if status.success()) => {
            ReflinkStatus::Supported {
                mechanism: CopyMechanism::KernelReflink,
            }
        }
        Ok(captured) => {
            let reason = String::from_utf8_lossy(&captured.stderr).trim().to_owned();
            ReflinkStatus::FallbackCopy {
                reason: if reason.is_empty() {
                    default_reason.to_owned()
                } else {
                    reason
                },
            }
        }
        Err(err) => ReflinkStatus::FallbackCopy {
            reason: format!("OS reflink probe failed: {err}"),
        },
    }
}
