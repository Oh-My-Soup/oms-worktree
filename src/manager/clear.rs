//! Bulk removal of managed worktrees that keeps everything whose loss would matter.

use std::fs;

use crate::{
    error::WorktreeError,
    manager::{
        ClearFailure, ClearProtected, ClearWorktreesReport, ClearWorktreesRequest,
        ManagedWorktreeEntry, RemoveWorktreeRequest, WorktreeManager,
        inspect::{SourceIdentity, verify_worktree_belongs_to_repo},
    },
    types::{ManagedWorktreeKind, WorktreePresence},
};

/// How an entry relates to the repository that a clear is limited to.
enum Scope {
    Inside,
    OtherRepository,
    /// The entry does not say which repository it belongs to.
    Unknown,
}

impl WorktreeManager {
    /// Remove orphaned (or all, with `include_live`) managed worktrees under
    /// [`Self::worktree_root`].
    ///
    /// Without `force`, an entry stays if it has uncommitted changes or commits that no branch
    /// contains, if that cannot be checked, or if a running task uses it. Entries of other
    /// repositories than `source_dir` always stay.
    pub async fn clear_worktrees(
        &self,
        request: ClearWorktreesRequest,
    ) -> Result<ClearWorktreesReport, WorktreeError> {
        let source = request.source_dir.as_deref().map(SourceIdentity::of);
        let mut report = ClearWorktreesReport::default();

        for entry in self.list(None)? {
            if !request.include_live && !entry.is_orphaned() {
                report.kept.push(entry.id);
                continue;
            }

            let protected_reason = match clear_scope(&entry, source.as_ref(), request.force) {
                Scope::OtherRepository => {
                    report.kept.push(entry.id);
                    continue;
                }
                Scope::Unknown => Some("its repository is unknown".to_owned()),
                Scope::Inside if request.force => None,
                Scope::Inside => self.reason_to_keep(&entry).await,
            };
            if let Some(reason) = protected_reason {
                report.kept.push(entry.id.clone());
                report.protected.push(ClearProtected {
                    id: entry.id,
                    path: entry.path,
                    reason,
                });
                continue;
            }

            if request.dry_run {
                report.would_remove.push(entry.id);
                continue;
            }
            let removed = self
                .remove(RemoveWorktreeRequest {
                    id: entry.id.clone(),
                    force: request.force,
                    delete_branch: false,
                    force_delete_branch: false,
                })
                .await;
            match removed {
                Ok(_) => report.removed.push(entry.id),
                Err(err) => report.failed.push(ClearFailure {
                    id: entry.id,
                    path: entry.path,
                    error: err.to_string(),
                }),
            }
        }

        Ok(report)
    }

    /// Why removing `entry` could lose work, or `None` if everything in it is safe elsewhere.
    async fn reason_to_keep(&self, entry: &ManagedWorktreeEntry) -> Option<String> {
        if entry.kind == ManagedWorktreeKind::Empty {
            return None;
        }
        if entry.kind == ManagedWorktreeKind::TaskIsolation && !entry.is_orphaned() {
            return Some("a running task uses it".to_owned());
        }
        self.unsaved_work(entry)
            .await
            .unwrap_or_else(|error| Some(format!("it cannot be checked: {error}")))
    }

    async fn unsaved_work(
        &self,
        entry: &ManagedWorktreeEntry,
    ) -> Result<Option<String>, WorktreeError> {
        let is_checkout = fs::symlink_metadata(entry.path.join(".git")).is_ok();
        let is_linked = entry
            .source_dir
            .as_deref()
            .is_some_and(|source| verify_worktree_belongs_to_repo(&entry.path, source));
        if is_checkout && !is_linked {
            return Ok(Some(
                "it cannot be checked: its `.git` does not lead to its repository".to_owned(),
            ));
        }

        let status = self.status(&entry.path, None, None).await?;
        let has_baseline = match status.presence {
            WorktreePresence::GitCheckout => true,
            WorktreePresence::SnapshotWorkspace => self
                .load_meta_record(&entry.id)?
                .is_some_and(|record| record.baseline_tree.is_some()),
            WorktreePresence::Missing | WorktreePresence::PlainDirectory => false,
        };
        if !has_baseline {
            return Ok(Some(
                "it cannot be checked: its original state is not recorded".to_owned(),
            ));
        }
        if status.dirty {
            return Ok(Some(format!(
                "it has uncommitted changes in {} file(s)",
                status.changed_files.len()
            )));
        }

        // Commits on a branch stay in the repository, but those of a detached `HEAD` do not.
        let detached_head = status.head_commit.filter(|_| status.branch.is_none());
        let Some(head) = detached_head else {
            return Ok(None);
        };
        let is_saved = self.git.is_reachable_from_a_ref(&entry.path, &head).await?;
        Ok((!is_saved).then(|| "it has commits that no branch contains".to_owned()))
    }
}

fn clear_scope(
    entry: &ManagedWorktreeEntry,
    source: Option<&SourceIdentity>,
    force: bool,
) -> Scope {
    if entry.kind == ManagedWorktreeKind::Empty || (source.is_none() && force) {
        return Scope::Inside;
    }
    let Some(entry_source) = &entry.source_dir else {
        return Scope::Unknown;
    };
    if source.is_some_and(|wanted| wanted.matches(entry_source)) {
        Scope::Inside
    } else {
        Scope::OtherRepository
    }
}
