//! Windows process liveness lookup for ownership markers (`CS-46`).

use oms_confinement::process_is_running;

pub(super) fn is_process_alive(pid: u32) -> bool {
    process_is_running(pid)
}

pub(super) fn process_start_token(_pid: u32) -> Option<String> {
    None
}
