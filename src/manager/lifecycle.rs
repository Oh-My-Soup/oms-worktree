//! Managed Git & snapshot worktree mutating lifecycle (`add`, `remove`) and slot allocation.

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

use oms_platform_user::canonicalize;

use crate::{
    copy::{copy_workspace_confined, remove_dir_confined},
    error::WorktreeError,
    git::{PorcelainWorktree, RepoInfo, os_args},
    manager::{
        AddWorktreeRequest, MAX_DISAMBIGUATION_ATTEMPTS, ManagedWorktree, RemoveWorktreeReport,
        RemoveWorktreeRequest, WorktreeManager, inspect::verify_worktree_belongs_to_repo,
    },
    ownership::{SANDBOX_BASELINE_GIT_DIRNAME, SANDBOX_WORKSPACE_DIRNAME, WorktreeMetaRecord},
    sanitize::{hash_path_prefix, sanitize_branch_to_slug, sanitize_raw_slug},
    types::{
        CommitSha, MAX_WORKTREE_ID_LEN, ManagedWorktreeKind, MaterializedStrategy,
        WorktreeCheckoutMode, WorktreeId, WorktreeSlug, WorktreeStrategy,
    },
};

impl WorktreeManager {
    /// Create a managed Git worktree or `CoW`/reflink snapshot sandbox strictly below
    /// [`Self::worktree_root`].
    pub async fn add(&self, request: AddWorktreeRequest) -> Result<ManagedWorktree, WorktreeError> {
        let canonical_source =
            canonicalize(&request.source_dir).map_err(|source| WorktreeError::Io {
                operation: "canonicalize source_dir",
                source,
            })?;
        let source_meta = fs::metadata(&canonical_source).map_err(|source| WorktreeError::Io {
            operation: "stat source_dir",
            source,
        })?;
        if !source_meta.is_dir() {
            return Err(WorktreeError::InvalidInput {
                field: "source_dir",
                reason: "source_dir must be an existing directory".to_owned(),
            });
        }

        let repo_probe = self.git.discover_repo(&canonical_source).await;
        let effective_strategy = match request.strategy {
            WorktreeStrategy::GitWorktree => {
                let repo = repo_probe?;
                if repo.head_commit.is_none() {
                    return Err(WorktreeError::UnbornRepository {
                        path: repo.repo_root,
                    });
                }
                EffectiveAddStrategy::Git(repo)
            }
            WorktreeStrategy::ReflinkCopy => match repo_probe {
                Ok(repo) => EffectiveAddStrategy::Reflink(Some(repo)),
                Err(WorktreeError::NotAGitRepository { .. }) => EffectiveAddStrategy::Reflink(None),
                Err(other) => return Err(other),
            },
            WorktreeStrategy::Auto => match repo_probe {
                Ok(repo) if repo.head_commit.is_some() => EffectiveAddStrategy::Git(repo),
                Ok(repo) => EffectiveAddStrategy::Reflink(Some(repo)),
                Err(WorktreeError::NotAGitRepository { .. }) => EffectiveAddStrategy::Reflink(None),
                Err(other) => return Err(other),
            },
        };

        let slug = resolve_request_slug(&request, &canonical_source)?;
        let created_at_ms = self.clock.now_unix_ms();

        match effective_strategy {
            EffectiveAddStrategy::Git(repo) => {
                self.add_git_worktree(repo, request, slug, created_at_ms)
                    .await
            }
            EffectiveAddStrategy::Reflink(maybe_repo) => {
                self.add_reflink_sandbox(canonical_source, maybe_repo, request, slug, created_at_ms)
                    .await
            }
        }
    }

    /// Remove a single managed worktree or sandbox strictly confined under [`Self::worktree_root`].
    pub async fn remove(
        &self,
        request: RemoveWorktreeRequest,
    ) -> Result<RemoveWorktreeReport, WorktreeError> {
        let base_dir = self.worktree_root().join(request.id.as_str());
        let contained = self.boundary.resolve(&base_dir)?;
        if contained.relative.as_os_str().is_empty() {
            return Err(WorktreeError::InvalidInput {
                field: "worktree_id",
                reason: "cannot remove worktree root itself".to_owned(),
            });
        }
        if !contained.absolute.exists() {
            self.delete_meta_record(&request.id);
            return Err(WorktreeError::WorktreeNotFound {
                identifier: request.id.to_string(),
            });
        }

        let entry = self.classify_managed_dir(request.id.clone(), contained.absolute.clone());
        let meta = self.load_meta_record(&request.id).ok().flatten();

        let mut deleted_branch = None;
        let mut kept_branch = None;

        let dot_git_is_file = fs::symlink_metadata(entry.path.join(".git"))
            .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_file());
        let has_snapshot_baseline = entry.reflink_status.is_some()
            || fs::symlink_metadata(contained.absolute.join(SANDBOX_BASELINE_GIT_DIRNAME))
                .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_dir());
        let is_git_backed_entry = entry.kind == ManagedWorktreeKind::GitWorktree
            || (entry.kind == ManagedWorktreeKind::TaskIsolation
                && dot_git_is_file
                && !has_snapshot_baseline);

        if is_git_backed_entry {
            if let Some(parent_repo) = entry.source_dir.as_deref() {
                if parent_repo.is_dir() {
                    let lock = self.repo_lock(parent_repo);
                    let _guard = lock.lock().await;
                    self.git.ensure_no_unsafe_repo_config(parent_repo).await?;

                    let branch_moved = if let Some(branch) = entry.branch.as_ref() {
                        if let Some(base_sha) =
                            meta.as_ref().and_then(|record| record.base_commit.as_ref())
                        {
                            self.git
                                .resolve_ref_optional(parent_repo, &branch.full_ref())
                                .await
                                .ok()
                                .flatten()
                                .is_none_or(|tip| &tip != base_sha)
                        } else {
                            // Without recorded `base_commit` provenance, assume the branch may
                            // have moved so non-force removal preserves it (`CS-34`).
                            true
                        }
                    } else {
                        false
                    };

                    self.delete_linked_worktree(&request, parent_repo, &entry.path)
                        .await?;
                    remove_dir_confined(&contained.absolute, &self.boundary)?;

                    if let Some(branch) = &entry.branch {
                        if request.delete_branch && (!branch_moved || request.force_delete_branch) {
                            let flag = if request.force_delete_branch {
                                "-D"
                            } else {
                                "-d"
                            };
                            let del_res = self
                                .git
                                .run_in_dir(
                                    parent_repo,
                                    "branch",
                                    &os_args(&["branch", flag, "--", branch.as_str()]),
                                    &[],
                                    None,
                                    None,
                                )
                                .await;
                            if del_res.is_ok_and(|out| out.success) {
                                deleted_branch = Some(branch.clone());
                            } else {
                                kept_branch = Some(branch.clone());
                            }
                        } else {
                            kept_branch = Some(branch.clone());
                        }
                    }

                    self.delete_meta_record(&request.id);
                    return Ok(RemoveWorktreeReport {
                        id: request.id,
                        removed_path: entry.path,
                        deleted_branch,
                        kept_branch,
                    });
                }
            }
            if !request.force {
                return Err(WorktreeError::InvalidInput {
                    field: "worktree_id",
                    reason: format!(
                        "worktree `{}` has an unverified or missing parent repository; pass force=true to remove",
                        request.id
                    ),
                });
            }
        }

        if !request.force
            && matches!(
                entry.kind,
                ManagedWorktreeKind::SnapshotSandbox | ManagedWorktreeKind::TaskIsolation
            )
            && !is_git_backed_entry
        {
            let status = self
                .status(
                    &entry.path,
                    entry.branch.as_ref(),
                    meta.as_ref().and_then(|record| record.base_commit.as_ref()),
                )
                .await?;
            if status.dirty {
                return Err(WorktreeError::DirtyWorktree {
                    identifier: request.id.to_string(),
                    changed_files: status.changed_files.len(),
                });
            }
        }

        remove_dir_confined(&contained.absolute, &self.boundary)?;
        self.delete_meta_record(&request.id);
        Ok(RemoveWorktreeReport {
            id: request.id,
            removed_path: entry.path,
            deleted_branch,
            kept_branch: entry.branch,
        })
    }

    /// Delete the linked worktree at `worktree_path` if its link is genuine and nothing in it would
    /// be lost, or in any case with `force`.
    async fn delete_linked_worktree(
        &self,
        request: &RemoveWorktreeRequest,
        parent_repo: &Path,
        worktree_path: &Path,
    ) -> Result<(), WorktreeError> {
        let is_verified = self
            .boundary
            .resolve(worktree_path)
            .is_ok_and(|resolved| verify_worktree_belongs_to_repo(&resolved.absolute, parent_repo));
        if !is_verified && !request.force {
            return Err(WorktreeError::InvalidInput {
                field: "worktree_id",
                reason: format!(
                    "worktree `{}` has an unverified or tampered `.git` link; pass force=true to remove",
                    request.id
                ),
            });
        }

        if is_verified {
            // The worktree can have a `config.worktree` of its own when
            // `extensions.worktreeConfig = true`.
            self.git.ensure_no_unsafe_repo_config(worktree_path).await?;
        }

        if !request.force {
            // Git decides whether anything would be lost.
            let mut args = os_args(&["worktree", "remove", "--"]);
            args.push(worktree_path.as_os_str().to_os_string());
            self.git
                .for_working_tree()
                .run_checked(parent_repo, "worktree remove", &args, &[], None, None)
                .await?;
        }

        self.discard_linked_worktree(parent_repo, worktree_path)
            .await
    }

    /// Delete `worktree_path` and make its repository forget it.
    ///
    /// `git worktree prune` would also drop the records of all other worktrees that are missing
    /// right now, for example on a drive that is not connected.
    pub(crate) async fn discard_linked_worktree(
        &self,
        repo_dir: &Path,
        worktree_path: &Path,
    ) -> Result<(), WorktreeError> {
        remove_dir_confined(worktree_path, &self.boundary)?;

        let mut args = os_args(&["worktree", "remove", "--force", "--force", "--"]);
        args.push(worktree_path.as_os_str().to_os_string());
        // Fails if there is no record (any more), and a stale record does no harm.
        let _forgotten = self
            .git
            .run_in_dir(repo_dir, "worktree remove", &args, &[], None, None)
            .await;
        Ok(())
    }

    async fn add_git_worktree(
        &self,
        repo: RepoInfo,
        request: AddWorktreeRequest,
        slug: WorktreeSlug,
        created_at_ms: u64,
    ) -> Result<ManagedWorktree, WorktreeError> {
        let lock = self.repo_lock(&repo.primary_root);
        let _guard = lock.lock().await;

        let base_commit = match &request.checkout_mode {
            WorktreeCheckoutMode::CreateBranch {
                branch,
                force_reset,
            } => {
                let exists = self.git.branch_exists(&repo.repo_root, branch).await?;
                if exists && !*force_reset {
                    return Err(WorktreeError::BranchAlreadyExists {
                        branch: branch.to_string(),
                    });
                }
                let base_ref_str = request
                    .base_ref
                    .as_ref()
                    .map_or("HEAD", crate::types::GitRef::as_str);
                self.git
                    .resolve_commit(&repo.repo_root, base_ref_str)
                    .await?
            }
            WorktreeCheckoutMode::ExistingBranch { branch } => {
                if !self.git.branch_exists(&repo.repo_root, branch).await? {
                    return Err(WorktreeError::InvalidInput {
                        field: "branch",
                        reason: format!("branch `{branch}` does not exist"),
                    });
                }
                self.git
                    .resolve_commit(&repo.repo_root, &branch.full_ref())
                    .await?
            }
            WorktreeCheckoutMode::Detached => {
                let base_ref_str = request
                    .base_ref
                    .as_ref()
                    .map_or("HEAD", crate::types::GitRef::as_str);
                self.git
                    .resolve_commit(&repo.repo_root, base_ref_str)
                    .await?
            }
        };

        let carried_patch = if request.keep_changes {
            self.capture_repo_uncommitted_patch(&repo.repo_root, &base_commit)
                .await?
        } else {
            String::new()
        };

        let existing = self.git.list_worktrees(&repo.repo_root).await?;
        let (worktree_id, worktree_path) =
            self.allocate_worktree_slot(&slug, &repo.primary_root, &existing)?;

        // Creating the worktree also creates or resets the branch, which a failure must undo.
        let changed_branch = match &request.checkout_mode {
            WorktreeCheckoutMode::CreateBranch { branch, .. } => {
                let full_ref = branch.full_ref();
                let previous = self
                    .git
                    .resolve_ref_optional(&repo.repo_root, &full_ref)
                    .await?;
                Some((full_ref, previous))
            }
            WorktreeCheckoutMode::ExistingBranch { .. } | WorktreeCheckoutMode::Detached => None,
        };

        let mut args = os_args(&["worktree", "add"]);
        let (branch_attached, detached) = match &request.checkout_mode {
            WorktreeCheckoutMode::Detached => {
                args.push(OsString::from("--detach"));
                args.push(OsString::from("--"));
                args.push(worktree_path.as_os_str().to_os_string());
                args.push(OsString::from(base_commit.as_str()));
                (None, true)
            }
            WorktreeCheckoutMode::ExistingBranch { branch } => {
                args.push(OsString::from("--"));
                args.push(worktree_path.as_os_str().to_os_string());
                args.push(OsString::from(branch.as_str()));
                (Some(branch.clone()), false)
            }
            WorktreeCheckoutMode::CreateBranch {
                branch,
                force_reset,
            } => {
                args.push(OsString::from(if *force_reset { "-B" } else { "-b" }));
                args.push(OsString::from(branch.as_str()));
                args.push(OsString::from("--"));
                args.push(worktree_path.as_os_str().to_os_string());
                args.push(OsString::from(base_commit.as_str()));
                (Some(branch.clone()), false)
            }
        };

        let meta = WorktreeMetaRecord {
            worktree_id: worktree_id.clone(),
            kind: ManagedWorktreeKind::GitWorktree,
            source_dir: repo.primary_root.clone(),
            branch: branch_attached.clone(),
            base_commit: Some(base_commit.clone()),
            baseline_tree: None,
            created_at_ms,
            session_id: request.session_id,
            run_id: None,
            reflink_status: None,
        };
        let materialized = self
            .materialize_git_worktree(&repo, &args, &worktree_path, &carried_patch, &meta)
            .await;
        if let Err(error) = materialized {
            self.undo_worktree_add(&repo, &worktree_path, changed_branch, &base_commit)
                .await;
            return Err(error);
        }
        let canonical_wt = canonicalize(&worktree_path).unwrap_or(worktree_path);

        Ok(ManagedWorktree {
            id: worktree_id,
            path: canonical_wt.clone(),
            base_dir: canonical_wt,
            source_dir: repo.primary_root,
            strategy: MaterializedStrategy::GitWorktree {
                branch: branch_attached,
                base_commit,
                detached,
            },
            kept_changes: request.keep_changes,
            created_at_ms,
            session_id: request.session_id,
        })
    }

    /// Check the worktree out, carry the changes over, and record where it came from.
    async fn materialize_git_worktree(
        &self,
        repo: &RepoInfo,
        add_args: &[OsString],
        worktree_path: &Path,
        carried_patch: &str,
        meta: &WorktreeMetaRecord,
    ) -> Result<(), WorktreeError> {
        self.git
            .for_working_tree()
            .run_checked(&repo.repo_root, "worktree add", add_args, &[], None, None)
            .await?;
        if !carried_patch.trim().is_empty() {
            let applied = self
                .git
                .run_apply(worktree_path, carried_patch.as_bytes(), false, false)
                .await?;
            crate::git::ensure_success("apply carried changes", applied)?;
        }
        self.save_meta_record(meta)
    }

    /// Remove what a failed `git worktree add` left behind, so that the next try can succeed.
    /// Best effort, because the caller reports the failure that led here.
    async fn undo_worktree_add(
        &self,
        repo: &RepoInfo,
        worktree_path: &Path,
        changed_branch: Option<(String, Option<CommitSha>)>,
        base_commit: &CommitSha,
    ) {
        let _discarded = self
            .discard_linked_worktree(&repo.repo_root, worktree_path)
            .await;
        let Some((full_ref, previous)) = changed_branch else {
            return;
        };

        // Both forms do nothing unless the branch still is where `git worktree add` put it.
        let args = match &previous {
            Some(tip) => os_args(&["update-ref", &full_ref, tip.as_str(), base_commit.as_str()]),
            None => os_args(&["update-ref", "-d", &full_ref, base_commit.as_str()]),
        };
        let _restored = self
            .git
            .run_in_dir(&repo.repo_root, "update-ref", &args, &[], None, None)
            .await;
    }

    async fn add_reflink_sandbox(
        &self,
        canonical_source: PathBuf,
        maybe_repo: Option<RepoInfo>,
        request: AddWorktreeRequest,
        slug: WorktreeSlug,
        created_at_ms: u64,
    ) -> Result<ManagedWorktree, WorktreeError> {
        let (worktree_id, base_dir) =
            self.allocate_and_create_worktree_dir(&slug, &canonical_source, &[])?;

        let workspace_dir = base_dir.join(SANDBOX_WORKSPACE_DIRNAME);
        let baseline_git_dir = base_dir.join(SANDBOX_BASELINE_GIT_DIRNAME);
        let requested_branch = request.branch().cloned();
        let limits = request
            .copy_limits
            .unwrap_or_else(|| self.config.default_copy_limits.clone());

        let copy_summary = match copy_workspace_confined(
            &canonical_source,
            &workspace_dir,
            &self.boundary,
            &limits,
        )
        .await
        {
            Ok(summary) => summary,
            Err(err) => {
                let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
                return Err(err);
            }
        };

        if let Err(err) = self.git.init_bare_baseline_store(&baseline_git_dir).await {
            let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
            return Err(err);
        }

        let tracked_ignored = if maybe_repo.is_some() {
            match self.git.tracked_ignored_files(&canonical_source).await {
                Ok(paths) => paths,
                Err(err) => {
                    let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
                    return Err(err);
                }
            }
        } else {
            Vec::new()
        };

        let baseline_tree = match self
            .git
            .snapshot_tree_with_external_git_dir(
                &baseline_git_dir,
                &workspace_dir,
                &self.temp_index_dir(),
                None,
                &tracked_ignored,
            )
            .await
        {
            Ok(tree) => tree,
            Err(err) => {
                let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
                return Err(err);
            }
        };

        let canonical_base = canonicalize(&base_dir).unwrap_or(base_dir);
        let canonical_workspace = canonicalize(&workspace_dir).unwrap_or(workspace_dir);
        let source_is_git = maybe_repo.is_some();
        let base_commit = maybe_repo.and_then(|repo| repo.head_commit);

        let meta = WorktreeMetaRecord {
            worktree_id: worktree_id.clone(),
            kind: ManagedWorktreeKind::SnapshotSandbox,
            source_dir: canonical_source.clone(),
            branch: requested_branch,
            base_commit: base_commit.clone(),
            baseline_tree: Some(baseline_tree),
            created_at_ms,
            session_id: request.session_id,
            run_id: None,
            reflink_status: Some(copy_summary.reflink_status.clone()),
        };
        self.write_sandbox_sidecar(&canonical_base, &meta)?;

        Ok(ManagedWorktree {
            id: worktree_id,
            path: canonical_workspace,
            base_dir: canonical_base,
            source_dir: canonical_source,
            strategy: MaterializedStrategy::ReflinkCopy {
                reflink_status: copy_summary.reflink_status,
                source_is_git,
                base_commit,
            },
            kept_changes: true,
            created_at_ms,
            session_id: request.session_id,
        })
    }

    pub(crate) async fn capture_repo_uncommitted_patch(
        &self,
        repo_root: &Path,
        base_commit: &CommitSha,
    ) -> Result<String, WorktreeError> {
        let base_tree_out = self
            .git
            .run_checked(
                repo_root,
                "rev-parse",
                &os_args(&["rev-parse", &format!("{}^{{tree}}", base_commit.as_str())]),
                &[],
                None,
                None,
            )
            .await?;
        let base_tree = CommitSha::parse(String::from_utf8_lossy(&base_tree_out.stdout).trim())?;
        let current_tree = self
            .git
            .snapshot_tree_in_git_repo(repo_root, &self.temp_index_dir())
            .await?;
        if current_tree == base_tree {
            return Ok(String::new());
        }
        self.git
            .diff_trees_in_repo(
                repo_root,
                &base_tree,
                &current_tree,
                self.config.default_max_patch_bytes,
            )
            .await
    }

    pub(crate) fn allocate_worktree_slot(
        &self,
        slug: &WorktreeSlug,
        source_dir: &Path,
        existing_git_worktrees: &[PorcelainWorktree],
    ) -> Result<(WorktreeId, PathBuf), WorktreeError> {
        self.allocate_slot_inner(slug, source_dir, existing_git_worktrees, false)
    }

    /// Atomically claim and create a fresh worktree container directory via `fs::create_dir`,
    /// retrying disambiguation suffixes on `AlreadyExists` so concurrent calls never collide.
    pub(crate) fn allocate_and_create_worktree_dir(
        &self,
        slug: &WorktreeSlug,
        source_dir: &Path,
        existing_git_worktrees: &[PorcelainWorktree],
    ) -> Result<(WorktreeId, PathBuf), WorktreeError> {
        self.allocate_slot_inner(slug, source_dir, existing_git_worktrees, true)
    }

    fn allocate_slot_inner(
        &self,
        slug: &WorktreeSlug,
        source_dir: &Path,
        existing_git_worktrees: &[PorcelainWorktree],
        create_atomically: bool,
    ) -> Result<(WorktreeId, PathBuf), WorktreeError> {
        let hash = hash_path_prefix(source_dir);
        let registered: BTreeSet<PathBuf> = existing_git_worktrees
            .iter()
            .map(|entry| canonicalize(&entry.path).unwrap_or_else(|_| entry.path.clone()))
            .collect();

        let max_prefix_len = MAX_WORKTREE_ID_LEN.saturating_sub(18);
        let prefix: String = slug.as_str().chars().take(max_prefix_len).collect();
        let trimmed_prefix = prefix.trim_end_matches(['-', '.']);
        let base_stem = if trimmed_prefix.is_empty() {
            "wt"
        } else {
            trimmed_prefix
        };

        for attempt in 0..MAX_DISAMBIGUATION_ATTEMPTS {
            let candidate_name = if attempt == 0 {
                format!("{base_stem}-{hash}")
            } else {
                let suffix = attempt.saturating_add(1);
                format!("{base_stem}-{hash}-{suffix}")
            };
            let id = WorktreeId::parse(&candidate_name)?;
            let candidate_path = self.worktree_root().join(id.as_str());
            let contained = self.boundary.resolve(&candidate_path)?;
            if registered.contains(&contained.absolute) {
                continue;
            }
            if create_atomically {
                match fs::create_dir(&contained.absolute) {
                    Ok(()) => return Ok((id, contained.absolute)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(source) => {
                        return Err(WorktreeError::Io {
                            operation: "atomically create worktree slot directory",
                            source,
                        });
                    }
                }
            } else {
                match fs::symlink_metadata(&contained.absolute) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return Ok((id, contained.absolute));
                    }
                    Ok(_) => {}
                    Err(source) => {
                        return Err(WorktreeError::Io {
                            operation: "probe worktree slot availability",
                            source,
                        });
                    }
                }
            }
        }

        Err(WorktreeError::PathAllocationExhausted {
            slug: slug.to_string(),
            attempts: MAX_DISAMBIGUATION_ATTEMPTS,
        })
    }
}

enum EffectiveAddStrategy {
    Git(RepoInfo),
    Reflink(Option<RepoInfo>),
}

fn resolve_request_slug(
    request: &AddWorktreeRequest,
    canonical_source: &Path,
) -> Result<WorktreeSlug, WorktreeError> {
    if let Some(slug) = &request.slug {
        return Ok(slug.clone());
    }
    if let Some(branch) = request.branch() {
        return sanitize_branch_to_slug(branch);
    }
    let fallback_name = canonical_source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("worktree");
    sanitize_raw_slug(fallback_name)
}
