//! Porcelain output parsers for `git worktree list --porcelain` and `git status --porcelain=v1 -z`.

use std::path::PathBuf;

use oms_platform_user::canonicalize;

use crate::types::CommitSha;

/// Parsed entry from `git worktree list --porcelain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PorcelainWorktree {
    pub(crate) path: PathBuf,
    pub(crate) head: Option<CommitSha>,
    pub(crate) branch: Option<String>,
    pub(crate) detached: bool,
    pub(crate) bare: bool,
    pub(crate) prunable: bool,
}

/// Parsed status summary from `git status --porcelain=v1 -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PorcelainStatus {
    pub(crate) staged_count: usize,
    pub(crate) unstaged_count: usize,
    pub(crate) untracked_count: usize,
    pub(crate) changed_paths: Vec<String>,
    pub(crate) raw_porcelain: String,
}

/// Parse `git worktree list --porcelain` blocks into structured entries.
pub(crate) fn parse_worktree_porcelain(text: &str) -> Vec<PorcelainWorktree> {
    let mut entries = Vec::new();
    let mut current_path: Option<PathBuf> = None;
    let mut current_head: Option<CommitSha> = None;
    let mut current_branch: Option<String> = None;
    let mut detached = false;
    let mut bare = false;
    let mut prunable = false;

    let flush = |entries: &mut Vec<PorcelainWorktree>,
                 path: &mut Option<PathBuf>,
                 head: &mut Option<CommitSha>,
                 branch: &mut Option<String>,
                 detached: &mut bool,
                 bare: &mut bool,
                 prunable: &mut bool| {
        if let Some(wt_path) = path.take() {
            let resolved = canonicalize(&wt_path).unwrap_or(wt_path);
            entries.push(PorcelainWorktree {
                path: resolved,
                head: head.take(),
                branch: branch.take(),
                detached: *detached,
                bare: *bare,
                prunable: *prunable,
            });
        }
        *detached = false;
        *bare = false;
        *prunable = false;
    };

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            flush(
                &mut entries,
                &mut current_path,
                &mut current_head,
                &mut current_branch,
                &mut detached,
                &mut bare,
                &mut prunable,
            );
            continue;
        }
        if let Some(path_str) = line.strip_prefix("worktree ") {
            flush(
                &mut entries,
                &mut current_path,
                &mut current_head,
                &mut current_branch,
                &mut detached,
                &mut bare,
                &mut prunable,
            );
            current_path = Some(PathBuf::from(path_str));
        } else if let Some(sha_str) = line.strip_prefix("HEAD ") {
            current_head = CommitSha::parse(sha_str).ok();
        } else if let Some(ref_str) = line.strip_prefix("branch ") {
            current_branch = Some(
                ref_str
                    .strip_prefix("refs/heads/")
                    .unwrap_or(ref_str)
                    .to_owned(),
            );
        } else if line == "detached" {
            detached = true;
        } else if line == "bare" {
            bare = true;
        } else if line == "prunable" || line.starts_with("prunable ") {
            prunable = true;
        }
    }

    flush(
        &mut entries,
        &mut current_path,
        &mut current_head,
        &mut current_branch,
        &mut detached,
        &mut bare,
        &mut prunable,
    );
    entries
}

/// Parse `git status --porcelain=v1 -z` NUL-delimited records.
pub(crate) fn parse_porcelain_status(bytes: &[u8]) -> PorcelainStatus {
    let mut staged_count = 0usize;
    let mut unstaged_count = 0usize;
    let mut untracked_count = 0usize;
    let mut changed_paths = Vec::new();
    let raw_porcelain = String::from_utf8_lossy(bytes).into_owned();

    let mut records = bytes.split(|byte| *byte == 0);
    while let Some(record) = records.next() {
        if record.len() < 4 {
            continue;
        }
        let Some(index_code) = record.first().copied() else {
            continue;
        };
        let Some(worktree_code) = record.get(1).copied() else {
            continue;
        };
        if index_code == b'?' && worktree_code == b'?' {
            untracked_count = untracked_count.saturating_add(1);
        } else {
            if index_code != b' ' && index_code != b'!' {
                staged_count = staged_count.saturating_add(1);
            }
            if worktree_code != b' ' && worktree_code != b'!' {
                unstaged_count = unstaged_count.saturating_add(1);
            }
        }
        if let Some(path_bytes) = record.get(3..) {
            let path_text = String::from_utf8_lossy(path_bytes).into_owned();
            if !path_text.is_empty() {
                changed_paths.push(path_text);
            }
        }
        // Renames/copies emit an extra NUL-terminated source path entry.
        if matches!(index_code, b'R' | b'C') {
            let _source_entry = records.next();
        }
    }

    PorcelainStatus {
        staged_count,
        unstaged_count,
        untracked_count,
        changed_paths,
        raw_porcelain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_worktree_list_porcelain_entries() {
        let sample = "\
worktree /tmp/repo
HEAD 0123456789abcdef0123456789abcdef01234567
branch refs/heads/main

worktree /tmp/wt/feat-a
HEAD fedcba9876543210fedcba9876543210fedcba98
detached
prunable gitdir file points to non-existent location
";
        let parsed = parse_worktree_porcelain(sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].branch.as_deref(), Some("main"));
        assert!(!parsed[0].detached);
        assert!(parsed[1].detached);
        assert!(parsed[1].prunable);
    }

    #[test]
    fn parses_nul_delimited_porcelain_status_including_renames_and_untracked() {
        let raw = b"M  src/a.rs\0 M src/b.rs\0?? new.txt\0R  dest.rs\0orig.rs\0";
        let status = parse_porcelain_status(raw);
        assert_eq!(status.staged_count, 2);
        assert_eq!(status.unstaged_count, 1);
        assert_eq!(status.untracked_count, 1);
        assert_eq!(
            status.changed_paths,
            vec!["src/a.rs", "src/b.rs", "new.txt", "dest.rs"]
        );
    }
}
