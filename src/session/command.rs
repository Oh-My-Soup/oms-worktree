//! Strict parser for `/wt` and `oms worktree` commands rejecting git-flag injection and path
//! traversal at parse time (`CS-34`).

use crate::{
    error::WorktreeError,
    types::{BranchName, GitRef, WorktreeId, WorktreeStrategy},
};

/// Parsed `/wt` or `oms worktree` command with strictly validated arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeCommand {
    /// Switch the live session into a newly created worktree (`/wt [branch]`).
    SwitchNew {
        /// Optional validated branch name (`None` generates `wt/YYYYMMDD-HHMMSS`).
        branch: Option<BranchName>,
        /// Requested strategy.
        strategy: WorktreeStrategy,
        /// Carry uncommitted changes into the new worktree.
        keep_changes: bool,
    },
    /// Return the live session to its primary checkout (`/wt back`).
    Back,
    /// List managed worktrees (`/wt list [--json]`).
    List {
        /// Emit machine-readable JSON.
        json: bool,
    },
    /// Show status of the current worktree (`/wt status`).
    Status,
    /// Add a managed worktree (`/wt add <branch> [--base <ref>] [--strategy auto|git|reflink]`).
    Add {
        /// Branch name to create.
        branch: BranchName,
        /// Optional base commit-ish.
        base_ref: Option<GitRef>,
        /// Requested strategy.
        strategy: WorktreeStrategy,
    },
    /// Remove a managed worktree (`/wt remove <id> [--delete-branch] [--force]`).
    Remove {
        /// Worktree identifier to remove.
        id: WorktreeId,
        /// Delete the branch if unmoved.
        delete_branch: bool,
        /// Force removal.
        force: bool,
    },
    /// Clear orphaned or all managed worktrees (`/wt clear [--all] [--dry-run] [--json]`).
    Clear {
        /// Remove live worktrees as well as orphaned ones.
        include_live: bool,
        /// Dry-run without touching disk.
        dry_run: bool,
        /// Emit machine-readable JSON.
        json: bool,
    },
}

impl WorktreeCommand {
    /// Parse a `/wt ...` or `worktree ...` command string, rejecting git-flag injection and path
    /// traversal at parse time (`CS-34`).
    pub fn parse(raw: &str) -> Result<Self, WorktreeError> {
        let mut tokens: Vec<&str> = raw.split_whitespace().collect();
        if matches!(tokens.first().copied(), Some("/wt" | "wt" | "worktree")) {
            tokens.remove(0);
        }

        let Some(first) = tokens.first().copied() else {
            return Ok(Self::SwitchNew {
                branch: None,
                strategy: WorktreeStrategy::Auto,
                keep_changes: true,
            });
        };

        let rest = tokens.get(1..).unwrap_or(&[]);
        match first {
            "back" | "primary" => {
                if !rest.is_empty() {
                    return Err(WorktreeError::InvalidInput {
                        field: "command",
                        reason: "`back` does not accept extra arguments".to_owned(),
                    });
                }
                Ok(Self::Back)
            }
            "status" => {
                if !rest.is_empty() {
                    return Err(WorktreeError::InvalidInput {
                        field: "command",
                        reason: "`status` does not accept extra arguments".to_owned(),
                    });
                }
                Ok(Self::Status)
            }
            "list" | "ls" => parse_list_command(rest),
            "clear" => parse_clear_command(rest),
            "remove" | "rm" => parse_remove_command(rest),
            "add" => parse_add_command(rest),
            _ => parse_switch_new_command(&tokens),
        }
    }
}

fn parse_list_command(rest: &[&str]) -> Result<WorktreeCommand, WorktreeError> {
    let mut json = false;
    for token in rest {
        match *token {
            "--json" | "-j" => json = true,
            other => {
                return Err(WorktreeError::InvalidInput {
                    field: "list_flag",
                    reason: format!("unknown flag `{other}` for `list`"),
                });
            }
        }
    }
    Ok(WorktreeCommand::List { json })
}

fn parse_clear_command(rest: &[&str]) -> Result<WorktreeCommand, WorktreeError> {
    let mut include_live = false;
    let mut dry_run = false;
    let mut json = false;
    for token in rest {
        match *token {
            "--all" => include_live = true,
            "--dry-run" | "-n" => dry_run = true,
            "--json" | "-j" => json = true,
            other => {
                return Err(WorktreeError::InvalidInput {
                    field: "clear_flag",
                    reason: format!("unknown flag `{other}` for `clear`"),
                });
            }
        }
    }
    Ok(WorktreeCommand::Clear {
        include_live,
        dry_run,
        json,
    })
}

fn parse_remove_command(rest: &[&str]) -> Result<WorktreeCommand, WorktreeError> {
    let mut id: Option<WorktreeId> = None;
    let mut delete_branch = false;
    let mut force = false;
    for token in rest {
        match *token {
            "--delete-branch" => delete_branch = true,
            "--force" | "-f" => force = true,
            other if other.starts_with('-') => {
                return Err(WorktreeError::InvalidInput {
                    field: "remove_flag",
                    reason: format!("unknown or unsafe flag `{other}` for `remove`"),
                });
            }
            value => {
                if id.is_some() {
                    return Err(WorktreeError::InvalidInput {
                        field: "worktree_id",
                        reason: "multiple worktree IDs provided to `remove`".to_owned(),
                    });
                }
                id = Some(WorktreeId::parse(value)?);
            }
        }
    }
    let id = id.ok_or_else(|| WorktreeError::InvalidInput {
        field: "worktree_id",
        reason: "`remove` requires a worktree ID".to_owned(),
    })?;
    Ok(WorktreeCommand::Remove {
        id,
        delete_branch,
        force,
    })
}

fn parse_add_command(rest: &[&str]) -> Result<WorktreeCommand, WorktreeError> {
    let mut branch: Option<BranchName> = None;
    let mut base_ref: Option<GitRef> = None;
    let mut strategy = WorktreeStrategy::Auto;
    let mut iter = rest.iter().copied();
    while let Some(token) = iter.next() {
        match token {
            "--base" => {
                let val = iter.next().ok_or_else(|| WorktreeError::InvalidInput {
                    field: "base_ref",
                    reason: "`--base` requires a git ref value".to_owned(),
                })?;
                base_ref = Some(GitRef::parse(val)?);
            }
            "--strategy" => {
                let val = iter.next().ok_or_else(|| WorktreeError::InvalidInput {
                    field: "strategy",
                    reason: "`--strategy` requires `auto`, `git`, or `reflink`".to_owned(),
                })?;
                strategy = parse_strategy_flag(val)?;
            }
            other if other.starts_with('-') => {
                return Err(WorktreeError::InvalidInput {
                    field: "add_flag",
                    reason: format!("unknown or unsafe flag `{other}` for `add`"),
                });
            }
            value => {
                if branch.is_some() {
                    return Err(WorktreeError::InvalidInput {
                        field: "branch_name",
                        reason: "multiple branch names provided to `add`".to_owned(),
                    });
                }
                branch = Some(BranchName::parse(value)?);
            }
        }
    }
    let branch = branch.ok_or_else(|| WorktreeError::InvalidInput {
        field: "branch_name",
        reason: "`add` requires a branch name".to_owned(),
    })?;
    Ok(WorktreeCommand::Add {
        branch,
        base_ref,
        strategy,
    })
}

fn parse_switch_new_command(tokens: &[&str]) -> Result<WorktreeCommand, WorktreeError> {
    let mut branch: Option<BranchName> = None;
    let mut strategy = WorktreeStrategy::Auto;
    let mut keep_changes = true;
    let mut iter = tokens.iter().copied();
    while let Some(token) = iter.next() {
        match token {
            "--clean" => keep_changes = false,
            "--keep-changes" => keep_changes = true,
            "--strategy" => {
                let val = iter.next().ok_or_else(|| WorktreeError::InvalidInput {
                    field: "strategy",
                    reason: "`--strategy` requires `auto`, `git`, or `reflink`".to_owned(),
                })?;
                strategy = parse_strategy_flag(val)?;
            }
            other if other.starts_with('-') => {
                return Err(WorktreeError::InvalidInput {
                    field: "branch_name",
                    reason: format!("unknown flag or unsafe branch name `{other}`"),
                });
            }
            value => {
                if branch.is_some() {
                    return Err(WorktreeError::InvalidInput {
                        field: "branch_name",
                        reason: "multiple branch arguments provided".to_owned(),
                    });
                }
                branch = Some(BranchName::parse(value)?);
            }
        }
    }
    Ok(WorktreeCommand::SwitchNew {
        branch,
        strategy,
        keep_changes,
    })
}

fn parse_strategy_flag(raw: &str) -> Result<WorktreeStrategy, WorktreeError> {
    match raw {
        "auto" => Ok(WorktreeStrategy::Auto),
        "git" | "git_worktree" => Ok(WorktreeStrategy::GitWorktree),
        "reflink" | "reflink_copy" | "copy" => Ok(WorktreeStrategy::ReflinkCopy),
        other => Err(WorktreeError::InvalidInput {
            field: "strategy",
            reason: format!("unsupported strategy `{other}`; expected `auto`, `git`, or `reflink`"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_parser_accepts_valid_commands_and_rejects_flag_injection() {
        assert_eq!(
            WorktreeCommand::parse("/wt").unwrap(),
            WorktreeCommand::SwitchNew {
                branch: None,
                strategy: WorktreeStrategy::Auto,
                keep_changes: true,
            }
        );
        assert_eq!(
            WorktreeCommand::parse("/wt feat/refactor --strategy reflink --clean").unwrap(),
            WorktreeCommand::SwitchNew {
                branch: Some(BranchName::parse("feat/refactor").unwrap()),
                strategy: WorktreeStrategy::ReflinkCopy,
                keep_changes: false,
            }
        );
        assert_eq!(
            WorktreeCommand::parse("/wt clear --all --dry-run --json").unwrap(),
            WorktreeCommand::Clear {
                include_live: true,
                dry_run: true,
                json: true,
            }
        );
        assert_eq!(
            WorktreeCommand::parse("/wt back").unwrap(),
            WorktreeCommand::Back
        );

        for hostile in [
            "/wt --upload-pack=evil",
            "/wt ../escape",
            "/wt add -b evil",
            "/wt add feat --base --exec=sh",
            "/wt remove ../outside",
        ] {
            assert!(
                WorktreeCommand::parse(hostile).is_err(),
                "parser accepted hostile command `{hostile}`"
            );
        }
    }
}
