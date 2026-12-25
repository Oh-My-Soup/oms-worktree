//! Subagent `isolated: true` workspace runner helpers: prepare, capture patch, capture named
//! branch, dry-run `--check` validation, safe patch application, and cleanup.

use std::{ffi::OsString, fs, path::Path};

use oms_platform_fs_safe::WorkspaceBoundary;
use oms_platform_user::{canonicalize, replace_public_file};

use crate::{
    copy::{copy_workspace_confined, remove_dir_confined},
    error::{WorktreeError, redact_sensitive_text},
    git::{CommitIdentity, RepoInfo, SyntheticCommitRequest, ensure_success, os_args},
    manager::{
        IsolatedRunRequest, IsolatedWorkspace, WorktreeManager,
        inspect::verify_worktree_belongs_to_repo,
    },
    ownership::{
        SANDBOX_BASELINE_GIT_DIRNAME, SANDBOX_WORKSPACE_DIRNAME, WorktreeMetaRecord,
        write_owner_marker,
    },
    patch::{
        ApplyPatchOptions, ApplyPatchReport, CaptureBranchOptions, CapturePatchOptions,
        CapturedBranch, CapturedBranchOutcome, CapturedPatch, PatchApplyStatus, PatchCheckOutcome,
        build_captured_patch, validate_patch_for_target,
    },
    sanitize::sanitize_raw_slug,
    types::{CommitSha, ManagedWorktreeKind, MaterializedStrategy, WorktreeStrategy},
};

impl WorktreeManager {
    /// Materialize an isolated workspace for a subagent run (`isolated: true`).
    ///
    /// Writes the process ownership marker BEFORE creating the workspace so a concurrent
    /// [`Self::clear`] sweep never deletes an active subagent's sandbox. Captures the exact
    /// baseline tree OID after materialization so [`Self::capture_patch`] and
    /// [`Self::capture_branch`] capture ONLY edits made inside the isolated run.
    pub async fn prepare_isolated_run(
        &self,
        request: IsolatedRunRequest,
    ) -> Result<IsolatedWorkspace, WorktreeError> {
        let canonical_source =
            canonicalize(&request.source_dir).map_err(|source| WorktreeError::Io {
                operation: "canonicalize isolated run source_dir",
                source,
            })?;
        let source_meta = fs::metadata(&canonical_source).map_err(|source| WorktreeError::Io {
            operation: "stat isolated run source_dir",
            source,
        })?;
        if !source_meta.is_dir() {
            return Err(WorktreeError::InvalidInput {
                field: "source_dir",
                reason: "source_dir must be an existing directory".to_owned(),
            });
        }

        let repo_probe = self.git.discover_repo(&canonical_source).await;
        let effective = match request.strategy {
            WorktreeStrategy::GitWorktree => {
                let repo = repo_probe?;
                if repo.head_commit.is_none() {
                    return Err(WorktreeError::UnbornRepository {
                        path: repo.repo_root,
                    });
                }
                EffectiveIsolation::Git(repo)
            }
            WorktreeStrategy::ReflinkCopy => match repo_probe {
                Ok(repo) => EffectiveIsolation::Reflink(Some(repo)),
                Err(WorktreeError::NotAGitRepository { .. }) => EffectiveIsolation::Reflink(None),
                Err(other) => return Err(other),
            },
            WorktreeStrategy::Auto => match repo_probe {
                Ok(repo) if repo.head_commit.is_some() => EffectiveIsolation::Git(repo),
                Ok(repo) => EffectiveIsolation::Reflink(Some(repo)),
                Err(WorktreeError::NotAGitRepository { .. }) => EffectiveIsolation::Reflink(None),
                Err(other) => return Err(other),
            },
        };

        let slug = sanitize_raw_slug(&format!("iso-{}", request.run_id.as_str()))?;
        let created_at_ms = self.clock.now_unix_ms();

        match effective {
            EffectiveIsolation::Git(repo) => {
                self.prepare_git_isolated_run(repo, request, slug, created_at_ms)
                    .await
            }
            EffectiveIsolation::Reflink(maybe_repo) => {
                self.prepare_reflink_isolated_run(
                    canonical_source,
                    maybe_repo,
                    request,
                    slug,
                    created_at_ms,
                )
                .await
            }
        }
    }

    /// Capture all edits (modified, staged, committed, added, and deleted files) made inside
    /// `workspace` relative to its starting baseline as a validated unified diff patch.
    pub async fn capture_patch(
        &self,
        workspace: &IsolatedWorkspace,
        options: CapturePatchOptions,
    ) -> Result<CapturedPatch, WorktreeError> {
        if !workspace.base_dir.is_absolute() {
            return Err(WorktreeError::InvalidInput {
                field: "base_dir",
                reason: "isolated workspace base_dir must be an absolute path".to_owned(),
            });
        }
        if !workspace.workspace_path.is_absolute() {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_path",
                reason: "isolated workspace_path must be an absolute path".to_owned(),
            });
        }
        let contained_base = self.boundary.resolve(&workspace.base_dir)?;
        if contained_base.relative.as_os_str().is_empty() {
            return Err(WorktreeError::InvalidInput {
                field: "base_dir",
                reason: "isolated workspace base_dir cannot be worktree root itself".to_owned(),
            });
        }
        let contained_workspace = self.boundary.resolve(&workspace.workspace_path)?;
        if contained_workspace.relative.as_os_str().is_empty()
            || !contained_workspace
                .absolute
                .starts_with(&contained_base.absolute)
        {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_path",
                reason: "isolated workspace_path must be contained inside workspace base_dir"
                    .to_owned(),
            });
        }

        let patch_text = if let Some(git_dir) = &workspace.baseline_git_dir {
            let contained_git_dir = self.boundary.resolve(git_dir)?;
            if !contained_git_dir
                .absolute
                .starts_with(&contained_base.absolute)
            {
                return Err(WorktreeError::InvalidInput {
                    field: "baseline_git_dir",
                    reason: "isolated baseline_git_dir must be contained inside workspace base_dir"
                        .to_owned(),
                });
            }
            let current_tree = self
                .git
                .snapshot_tree_with_external_git_dir(
                    &contained_git_dir.absolute,
                    &contained_workspace.absolute,
                    &self.temp_index_dir(),
                    Some(&workspace.baseline_tree),
                    &[],
                )
                .await?;
            if current_tree == workspace.baseline_tree {
                String::new()
            } else {
                self.git
                    .diff_trees_with_external_git_dir(
                        &contained_git_dir.absolute,
                        &workspace.baseline_tree,
                        &current_tree,
                        options.max_patch_bytes,
                    )
                    .await?
            }
        } else {
            if !matches!(workspace.strategy, MaterializedStrategy::GitWorktree { .. }) {
                return Err(WorktreeError::InvalidInput {
                    field: "baseline_git_dir",
                    reason: "reflink/copy isolated workspace requires baseline_git_dir".to_owned(),
                });
            }
            if !verify_worktree_belongs_to_repo(
                &contained_workspace.absolute,
                &workspace.source_dir,
            ) {
                return Err(WorktreeError::InvalidInput {
                    field: "workspace_path",
                    reason: "isolated git worktree does not belong to source repository or its .git pointer was tampered with".to_owned(),
                });
            }
            self.git
                .ensure_no_unsafe_repo_config(&contained_workspace.absolute)
                .await?;
            let current_tree = self
                .git
                .snapshot_tree_in_git_repo(&contained_workspace.absolute, &self.temp_index_dir())
                .await?;
            if current_tree == workspace.baseline_tree {
                String::new()
            } else {
                self.git
                    .diff_trees_in_repo(
                        &contained_workspace.absolute,
                        &workspace.baseline_tree,
                        &current_tree,
                        options.max_patch_bytes,
                    )
                    .await?
            }
        };

        let base_commit = match &workspace.strategy {
            MaterializedStrategy::GitWorktree { base_commit, .. } => Some(base_commit.clone()),
            MaterializedStrategy::ReflinkCopy { base_commit, .. } => base_commit.clone(),
        };

        let mut captured = build_captured_patch(
            workspace.run_id.clone(),
            patch_text,
            base_commit,
            options.max_patch_bytes,
            false,
        )?;

        if let Some(artifact_path) = options.write_artifact_path {
            let contained = self.boundary.resolve(&artifact_path)?;
            if let Some(parent) = contained.absolute.parent() {
                fs::create_dir_all(parent).map_err(|source| WorktreeError::Io {
                    operation: "create patch artifact parent directory",
                    source,
                })?;
            }
            replace_public_file(&contained.absolute, captured.patch_text.as_bytes()).map_err(
                |source| WorktreeError::Io {
                    operation: "write captured patch artifact",
                    source,
                },
            )?;
            captured.artifact_path = Some(contained.absolute);
        }

        Ok(captured)
    }

    /// Capture changes from `workspace` onto a named branch in the target Git repository without
    /// modifying the target repository's working tree or checked-out branch.
    pub async fn capture_branch(
        &self,
        workspace: &IsolatedWorkspace,
        options: CaptureBranchOptions,
    ) -> Result<CapturedBranchOutcome, WorktreeError> {
        let repo = self.git.discover_repo(&workspace.source_dir).await?;
        let base_commit = match &workspace.strategy {
            MaterializedStrategy::GitWorktree { base_commit, .. } => base_commit.clone(),
            MaterializedStrategy::ReflinkCopy {
                base_commit: Some(sha),
                ..
            } => sha.clone(),
            MaterializedStrategy::ReflinkCopy {
                base_commit: None, ..
            } => repo
                .head_commit
                .ok_or_else(|| WorktreeError::UnbornRepository {
                    path: repo.repo_root.clone(),
                })?,
        };

        let lock = self.repo_lock(&repo.primary_root);
        let _guard = lock.lock().await;

        if !options.force_overwrite
            && self
                .git
                .branch_exists(&repo.repo_root, &options.branch_name)
                .await?
        {
            return Err(WorktreeError::BranchAlreadyExists {
                branch: options.branch_name.to_string(),
            });
        }

        // Never overwrite a branch currently checked out in the target repository or any linked
        // worktree, even when `force_overwrite: true`.
        let checked_out_in_target = self
            .git
            .current_branch(&repo.repo_root)
            .await?
            .is_some_and(|current| current == options.branch_name);
        let checked_out_in_any_worktree = self
            .git
            .list_worktrees(&repo.repo_root)
            .await?
            .iter()
            .any(|wt| wt.branch.as_deref() == Some(options.branch_name.as_str()));
        if checked_out_in_target || checked_out_in_any_worktree {
            return Err(WorktreeError::InvalidInput {
                field: "branch_name",
                reason: format!(
                    "cannot update branch `{}` while it is checked out in a worktree",
                    options.branch_name
                ),
            });
        }

        let captured = self
            .capture_patch(
                workspace,
                CapturePatchOptions {
                    max_patch_bytes: options.max_patch_bytes,
                    write_artifact_path: None,
                },
            )
            .await?;

        if captured.is_empty {
            return Ok(CapturedBranchOutcome::NoChanges);
        }

        let commit_message = options
            .commit_message
            .as_deref()
            .filter(|msg| !msg.trim().is_empty())
            .map_or_else(
                || format!("Changes from isolated task {}", workspace.run_id),
                ToOwned::to_owned,
            );
        let timestamp_secs = self.clock.now_unix_ms() / 1000;
        let identity = CommitIdentity {
            author_name: &options.author_name,
            author_email: &options.author_email,
            timestamp_secs,
        };

        let temp_dir = self.temp_index_dir();
        let head_commit = self
            .git
            .commit_patch_synthetic(SyntheticCommitRequest {
                repo_dir: &repo.repo_root,
                temp_dir: &temp_dir,
                parent_commit: &base_commit,
                patch_text: &captured.patch_text,
                commit_message: &commit_message,
                identity: &identity,
                allow_three_way: options.allow_three_way,
            })
            .await?;

        let full_ref = options.branch_name.full_ref();
        if options.force_overwrite {
            self.git
                .run_checked(
                    &repo.repo_root,
                    "update-ref",
                    &os_args(&["update-ref", &full_ref, head_commit.as_str()]),
                    &[],
                    None,
                    None,
                )
                .await?;
        } else {
            let zero_oid = "0".repeat(head_commit.as_str().len());
            self.git
                .run_checked(
                    &repo.repo_root,
                    "update-ref",
                    &os_args(&["update-ref", &full_ref, head_commit.as_str(), &zero_oid]),
                    &[],
                    None,
                    None,
                )
                .await?;
        }

        Ok(CapturedBranchOutcome::Committed(CapturedBranch {
            branch_name: options.branch_name,
            base_commit,
            head_commit,
            patch_digest: captured.digest,
            touched_files: captured.touched_files,
            commit_count: 1,
        }))
    }

    /// Perform a non-mutating validation + `git apply --check` dry-run against `target_dir`.
    pub async fn check_captured_patch(
        &self,
        target_dir: &Path,
        patch: &CapturedPatch,
    ) -> Result<PatchCheckOutcome, WorktreeError> {
        let canonical_target = canonicalize(target_dir).map_err(|source| WorktreeError::Io {
            operation: "canonicalize patch target_dir",
            source,
        })?;
        let target_boundary = WorkspaceBoundary::new(&canonical_target)?;
        let touched_files = validate_patch_for_target(
            patch,
            &target_boundary,
            self.config.default_max_patch_bytes,
            false,
        )?;
        if patch.is_empty || touched_files.is_empty() {
            return Ok(PatchCheckOutcome::EmptyNoop);
        }

        let normalized = ensure_trailing_newline(&patch.patch_text);

        let forward = self
            .git
            .run_apply(&canonical_target, normalized.as_bytes(), true, false)
            .await?;
        if forward.success {
            return Ok(PatchCheckOutcome::Applicable { touched_files });
        }

        let reverse = self
            .git
            .run_apply(&canonical_target, normalized.as_bytes(), true, true)
            .await?;
        if reverse.success {
            return Ok(PatchCheckOutcome::AlreadyApplied { touched_files });
        }

        let stderr = redact_sensitive_text(String::from_utf8_lossy(&forward.stderr).trim());
        Ok(PatchCheckOutcome::Conflict { stderr })
    }

    /// Validate a captured patch, run a mandatory `git apply --check` dry-run first, and (unless
    /// `options.dry_run` is `true`) atomically apply it onto `target_dir` under a per-repo lock.
    pub async fn apply_captured_patch(
        &self,
        target_dir: &Path,
        patch: &CapturedPatch,
        options: ApplyPatchOptions,
    ) -> Result<ApplyPatchReport, WorktreeError> {
        let canonical_target = canonicalize(target_dir).map_err(|source| WorktreeError::Io {
            operation: "canonicalize patch target_dir",
            source,
        })?;
        let lock = self.repo_lock(&canonical_target);
        let _guard = lock.lock().await;

        let target_boundary = WorkspaceBoundary::new(&canonical_target)?;
        let touched_files = validate_patch_for_target(
            patch,
            &target_boundary,
            options.max_patch_bytes,
            options.allow_symlink_patches,
        )?;

        if patch.is_empty || touched_files.is_empty() {
            return Ok(ApplyPatchReport {
                status: PatchApplyStatus::EmptyNoop,
                digest: patch.digest.clone(),
                touched_files: Vec::new(),
                dry_run_checked: false,
            });
        }

        let normalized = ensure_trailing_newline(&patch.patch_text);

        // Mandatory dry-run `git apply --check` BEFORE any mutation (`CS-34`).
        let check_out = self
            .git
            .run_apply(&canonical_target, normalized.as_bytes(), true, false)
            .await?;

        if !check_out.success {
            if options.check_idempotent {
                let reverse_out = self
                    .git
                    .run_apply(&canonical_target, normalized.as_bytes(), true, true)
                    .await?;
                if reverse_out.success {
                    return Ok(ApplyPatchReport {
                        status: PatchApplyStatus::AlreadyApplied,
                        digest: patch.digest.clone(),
                        touched_files,
                        dry_run_checked: true,
                    });
                }
            }
            let stderr = redact_sensitive_text(String::from_utf8_lossy(&check_out.stderr).trim());
            return Err(WorktreeError::PatchCheckFailed { stderr });
        }

        if options.dry_run {
            return Ok(ApplyPatchReport {
                status: PatchApplyStatus::DryRunPassed,
                digest: patch.digest.clone(),
                touched_files,
                dry_run_checked: true,
            });
        }

        let apply_out = self
            .git
            .run_apply(&canonical_target, normalized.as_bytes(), false, false)
            .await?;
        ensure_success("apply", apply_out)?;

        Ok(ApplyPatchReport {
            status: PatchApplyStatus::Applied,
            digest: patch.digest.clone(),
            touched_files,
            dry_run_checked: true,
        })
    }

    /// Tear down an [`IsolatedWorkspace`] safely inside [`Self::worktree_root`].
    pub async fn cleanup_isolated_run(
        &self,
        workspace: &IsolatedWorkspace,
    ) -> Result<(), WorktreeError> {
        if !workspace.base_dir.is_absolute() {
            return Err(WorktreeError::InvalidInput {
                field: "base_dir",
                reason: "isolated workspace base_dir must be an absolute path".to_owned(),
            });
        }
        if !workspace.workspace_path.is_absolute() {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_path",
                reason: "isolated workspace_path must be an absolute path".to_owned(),
            });
        }
        let contained_base = self.boundary.resolve(&workspace.base_dir)?;
        if contained_base.relative.as_os_str().is_empty() {
            return Err(WorktreeError::InvalidInput {
                field: "base_dir",
                reason: "cannot remove worktree root itself".to_owned(),
            });
        }
        let contained_workspace = self.boundary.resolve(&workspace.workspace_path)?;
        if contained_workspace.relative.as_os_str().is_empty()
            || !contained_workspace
                .absolute
                .starts_with(&contained_base.absolute)
        {
            return Err(WorktreeError::InvalidInput {
                field: "workspace_path",
                reason: "isolated workspace_path must be contained inside workspace base_dir"
                    .to_owned(),
            });
        }
        if matches!(workspace.strategy, MaterializedStrategy::GitWorktree { .. })
            && workspace.source_dir.is_dir()
        {
            let lock = self.repo_lock(&workspace.source_dir);
            let _guard = lock.lock().await;
            self.git
                .ensure_no_unsafe_repo_config(&workspace.source_dir)
                .await?;
            if verify_worktree_belongs_to_repo(&contained_workspace.absolute, &workspace.source_dir)
            {
                self.git
                    .ensure_no_unsafe_repo_config(&contained_workspace.absolute)
                    .await?;
                let _rm = self
                    .git
                    .run_in_dir(
                        &workspace.source_dir,
                        "worktree remove",
                        &[
                            OsString::from("worktree"),
                            OsString::from("remove"),
                            OsString::from("--force"),
                            OsString::from("--"),
                            contained_workspace.absolute.as_os_str().to_os_string(),
                        ],
                        &[],
                        None,
                        None,
                    )
                    .await;
            }
            let _prune = self
                .git
                .run_in_dir(
                    &workspace.source_dir,
                    "worktree prune",
                    &os_args(&["worktree", "prune"]),
                    &[],
                    None,
                    None,
                )
                .await;
        }
        remove_dir_confined(&contained_base.absolute, &self.boundary)?;
        self.delete_meta_record(&workspace.worktree_id);
        Ok(())
    }

    async fn prepare_git_isolated_run(
        &self,
        repo: RepoInfo,
        request: IsolatedRunRequest,
        slug: crate::types::WorktreeSlug,
        created_at_ms: u64,
    ) -> Result<IsolatedWorkspace, WorktreeError> {
        let lock = self.repo_lock(&repo.primary_root);
        let _guard = lock.lock().await;

        let base_ref_str = request
            .base_ref
            .as_ref()
            .map_or("HEAD", crate::types::GitRef::as_str);
        let base_commit = self
            .git
            .resolve_commit(&repo.repo_root, base_ref_str)
            .await?;

        let carried_patch = if request.carry_uncommitted_changes {
            self.capture_repo_uncommitted_patch(&repo.repo_root, &base_commit)
                .await?
        } else {
            String::new()
        };

        let existing = self.git.list_worktrees(&repo.repo_root).await?;
        let (worktree_id, base_dir) =
            self.allocate_and_create_worktree_dir(&slug, &repo.primary_root, &existing)?;

        // Write ownership marker BEFORE materializing the git worktree.
        if let Err(err) = write_owner_marker(
            &base_dir,
            &request.run_id,
            created_at_ms,
            request.session_id,
        ) {
            let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
            return Err(err);
        }

        let workspace_dir = base_dir.join(SANDBOX_WORKSPACE_DIRNAME);
        let add_args = vec![
            OsString::from("worktree"),
            OsString::from("add"),
            OsString::from("--detach"),
            OsString::from("--"),
            workspace_dir.as_os_str().to_os_string(),
            OsString::from(base_commit.as_str()),
        ];
        if let Err(err) = self
            .git
            .run_checked(&repo.repo_root, "worktree add", &add_args, &[], None, None)
            .await
        {
            let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
            return Err(err);
        }

        let canonical_base = canonicalize(&base_dir).unwrap_or(base_dir);
        let canonical_workspace = canonicalize(&workspace_dir).unwrap_or(workspace_dir);

        if !carried_patch.trim().is_empty() {
            let apply_out = self
                .git
                .run_apply(&canonical_workspace, carried_patch.as_bytes(), false, false)
                .await?;
            if !apply_out.success {
                let _cleanup_wt = self
                    .git
                    .run_in_dir(
                        &repo.repo_root,
                        "worktree remove",
                        &[
                            OsString::from("worktree"),
                            OsString::from("remove"),
                            OsString::from("--force"),
                            canonical_workspace.as_os_str().to_os_string(),
                        ],
                        &[],
                        None,
                        None,
                    )
                    .await;
                let _cleanup_dir = remove_dir_confined(&canonical_base, &self.boundary);
                ensure_success("apply carried WIP into isolated workspace", apply_out)?;
            }
        }

        let baseline_tree = if carried_patch.trim().is_empty() {
            let tree_out = self
                .git
                .run_checked(
                    &canonical_workspace,
                    "rev-parse",
                    &os_args(&["rev-parse", &format!("{}^{{tree}}", base_commit.as_str())]),
                    &[],
                    None,
                    None,
                )
                .await?;
            CommitSha::parse(String::from_utf8_lossy(&tree_out.stdout).trim())?
        } else {
            self.git
                .snapshot_tree_in_git_repo(&canonical_workspace, &self.temp_index_dir())
                .await?
        };

        let meta = WorktreeMetaRecord {
            worktree_id: worktree_id.clone(),
            kind: ManagedWorktreeKind::TaskIsolation,
            source_dir: repo.primary_root.clone(),
            branch: None,
            base_commit: Some(base_commit.clone()),
            baseline_tree: Some(baseline_tree.clone()),
            created_at_ms,
            session_id: request.session_id,
            run_id: Some(request.run_id.clone()),
            reflink_status: None,
        };
        self.write_sandbox_sidecar(&canonical_base, &meta)?;

        Ok(IsolatedWorkspace {
            run_id: request.run_id,
            worktree_id,
            workspace_path: canonical_workspace,
            base_dir: canonical_base,
            source_dir: repo.primary_root,
            strategy: MaterializedStrategy::GitWorktree {
                branch: None,
                base_commit,
                detached: true,
            },
            baseline_tree,
            baseline_git_dir: None,
            created_at_ms,
        })
    }

    async fn prepare_reflink_isolated_run(
        &self,
        canonical_source: std::path::PathBuf,
        maybe_repo: Option<RepoInfo>,
        request: IsolatedRunRequest,
        slug: crate::types::WorktreeSlug,
        created_at_ms: u64,
    ) -> Result<IsolatedWorkspace, WorktreeError> {
        let (worktree_id, base_dir) =
            self.allocate_and_create_worktree_dir(&slug, &canonical_source, &[])?;

        if let Err(err) = write_owner_marker(
            &base_dir,
            &request.run_id,
            created_at_ms,
            request.session_id,
        ) {
            let _cleanup = remove_dir_confined(&base_dir, &self.boundary);
            return Err(err);
        }

        let workspace_dir = base_dir.join(SANDBOX_WORKSPACE_DIRNAME);
        let baseline_git_dir = base_dir.join(SANDBOX_BASELINE_GIT_DIRNAME);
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
        let canonical_baseline_git = canonicalize(&baseline_git_dir).unwrap_or(baseline_git_dir);

        let source_is_git = maybe_repo.is_some();
        let base_commit = maybe_repo.and_then(|repo| repo.head_commit);

        let meta = WorktreeMetaRecord {
            worktree_id: worktree_id.clone(),
            kind: ManagedWorktreeKind::TaskIsolation,
            source_dir: canonical_source.clone(),
            branch: None,
            base_commit: base_commit.clone(),
            baseline_tree: Some(baseline_tree.clone()),
            created_at_ms,
            session_id: request.session_id,
            run_id: Some(request.run_id.clone()),
            reflink_status: Some(copy_summary.reflink_status.clone()),
        };
        self.write_sandbox_sidecar(&canonical_base, &meta)?;

        Ok(IsolatedWorkspace {
            run_id: request.run_id,
            worktree_id,
            workspace_path: canonical_workspace,
            base_dir: canonical_base,
            source_dir: canonical_source,
            strategy: MaterializedStrategy::ReflinkCopy {
                reflink_status: copy_summary.reflink_status,
                source_is_git,
                base_commit,
            },
            baseline_tree,
            baseline_git_dir: Some(canonical_baseline_git),
            created_at_ms,
        })
    }
}

enum EffectiveIsolation {
    Git(RepoInfo),
    Reflink(Option<RepoInfo>),
}

fn ensure_trailing_newline(text: &str) -> String {
    if text.ends_with('\n') {
        text.to_owned()
    } else {
        format!("{text}\n")
    }
}
