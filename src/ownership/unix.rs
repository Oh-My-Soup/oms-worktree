//! Unix process liveness and start-time token lookup for ownership markers (`CS-46`).

use oms_confinement::process_is_running;

pub(super) fn is_process_alive(pid: u32) -> bool {
    process_is_running(pid)
}

#[cfg(target_os = "linux")]
pub(super) fn process_start_token(pid: u32) -> Option<String> {
    // Field 22 of `/proc/<pid>/stat` is `starttime` in clock ticks since boot.
    // The `(comm)` field (2) may contain spaces and parentheses, so anchor after the final `)`.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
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
    use std::{
        path::Path,
        process::{Command, Stdio},
    };

    let ps_bin = [Path::new("/bin/ps"), Path::new("/usr/bin/ps")]
        .into_iter()
        .find(|candidate| candidate.is_file())?;
    let pid_text = pid.to_string();
    let output = Command::new(ps_bin)
        .args(["-o", "lstart=", "-p", pid_text.as_str()])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let started = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if started.is_empty() {
        None
    } else {
        Some(started)
    }
}
