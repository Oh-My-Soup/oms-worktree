//! Unix process liveness and start-time token lookup for ownership markers (`CS-46`).

#[cfg(target_os = "linux")]
use std::io::Read as _;
#[cfg(any(not(target_os = "linux"), test))]
use std::{
    ffi::OsStr,
    future::pending,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_confinement::process_is_running;
#[cfg(any(not(target_os = "linux"), test))]
use oms_confinement::{
    CHILD_LOCALE, CaptureEnd, StdioConfig, capture_output, default_search_path, spawn_clean_env,
};

/// Maximum bytes read from `/proc/<pid>/stat` on Linux (`CS-37`).
#[cfg(target_os = "linux")]
const MAX_PROC_STAT_BYTES: u64 = 8 * 1024;

/// Timeout for confined `ps` start-time lookup on non-Linux Unix (`CS-37`).
#[cfg(any(not(target_os = "linux"), test))]
const PS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum stdout + stderr bytes captured from `ps` (`CS-37`).
#[cfg(any(not(target_os = "linux"), test))]
const PS_LOOKUP_MAX_OUTPUT_BYTES: usize = 4096;

pub(super) fn is_process_alive(pid: u32) -> bool {
    process_is_running(pid)
}

#[cfg(target_os = "linux")]
pub(super) fn process_start_token(pid: u32) -> Option<String> {
    // Field 22 of `/proc/<pid>/stat` is `starttime` in clock ticks since boot.
    // The `(comm)` field (2) may contain spaces and parentheses, so anchor after the final `)`.
    let file = std::fs::File::open(format!("/proc/{pid}/stat")).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PROC_STAT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PROC_STAT_BYTES {
        return None;
    }
    let stat = String::from_utf8(bytes).ok()?;
    let comm_end = stat.rfind(')')?;
    let after_comm = stat.get(comm_end.checked_add(2)?..)?;
    let starttime = after_comm.split(' ').nth(19)?;
    if starttime.is_empty() {
        None
    } else {
        Some(starttime.to_owned())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn process_start_token(pid: u32) -> Option<String> {
    let ps_bin = [Path::new("/bin/ps"), Path::new("/usr/bin/ps")]
        .into_iter()
        .find(|candidate| candidate.is_file())?;
    let pid_text = pid.to_string();
    run_confined_token_query(
        ps_bin,
        &["-o", "lstart=", "-p", pid_text.as_str()],
        PS_LOOKUP_TIMEOUT,
        PS_LOOKUP_MAX_OUTPUT_BYTES,
    )
}

/// Execute a short read-only subprocess via `oms-confinement` (`spawn_clean_env` +
/// `capture_output`) on a dedicated helper thread so synchronous callers work safely both inside
/// and outside an active Tokio runtime while still enforcing clean environment, timeout,
/// process-tree teardown, and output byte bounds (`CS-19`, `CS-37`).
#[cfg(any(not(target_os = "linux"), test))]
fn run_confined_token_query(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> Option<String> {
    let owned_program: PathBuf = program.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    std::thread::Builder::new()
        .name("oms-wt-proc-token".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            runtime.block_on(query_confined_token_async(
                &owned_program,
                &owned_args,
                timeout,
                max_output_bytes,
            ))
        })
        .ok()?
        .join()
        .ok()?
}

#[cfg(any(not(target_os = "linux"), test))]
async fn query_confined_token_async(
    program: &Path,
    args: &[String],
    timeout: Duration,
    max_output_bytes: usize,
) -> Option<String> {
    let env_pairs = vec![
        ("PATH".to_owned(), default_search_path()),
        ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
        ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
    ];
    let tree = spawn_clean_env(
        program,
        args.iter().map(OsStr::new),
        None,
        &env_pairs,
        StdioConfig::NullStdinPipedOutputs,
    )
    .ok()?;
    let captured = capture_output(tree, timeout, max_output_bytes, pending())
        .await
        .ok()?;
    if captured.truncated {
        return None;
    }
    let CaptureEnd::Exited { status, .. } = captured.end else {
        return None;
    };
    if !status.success() {
        return None;
    }
    let started = String::from_utf8_lossy(&captured.stdout).trim().to_owned();
    if started.is_empty() {
        None
    } else {
        Some(started)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_token_query_captures_clean_output_and_enforces_timeout_and_output_bounds() {
        let sh_bin = Path::new("/bin/sh");
        assert!(sh_bin.is_file());

        // Positive control: short command returns trimmed token.
        let ok = run_confined_token_query(
            sh_bin,
            &["-c", "printf '  Mon Jan  1 00:00:00 2026\\n'"],
            PS_LOOKUP_TIMEOUT,
            PS_LOOKUP_MAX_OUTPUT_BYTES,
        );
        assert_eq!(ok.as_deref(), Some("Mon Jan  1 00:00:00 2026"));

        // Timeout bound kills hanging child and returns None promptly.
        let timed_out = run_confined_token_query(
            sh_bin,
            &["-c", "sleep 10"],
            Duration::from_millis(100),
            PS_LOOKUP_MAX_OUTPUT_BYTES,
        );
        assert_eq!(timed_out, None);

        // Output byte bound rejects oversized output fail-closed.
        let oversized =
            run_confined_token_query(sh_bin, &["-c", "printf '%06000d' 0"], PS_LOOKUP_TIMEOUT, 64);
        assert_eq!(oversized, None);
    }
}
