//! Worktree discovery (`list`), orphan classification, and live status/fingerprint inspection
//! (`status`).

use std::{
    ffi::OsStr,
    fmt::Write as _,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_platform_user::canonicalize;

use crate::{
    error::WorktreeError,
    git::{GitRunOptions, os_args},
    manager::{
        META_STORE_DIRNAME, ManagedWorktreeEntry, TEMP_INDEX_DIRNAME, WorktreeManager,
        WorktreeStatus,
    },
    ownership::{
        ISOLATION_OWNER_FILENAME, OwnerLiveness, SANDBOX_BASELINE_GIT_DIRNAME,
        SANDBOX_WORKSPACE_DIRNAME, WorktreeMetaRecord, check_owner_liveness,
    },
    types::{BranchName, CommitSha, ManagedWorktreeKind, WorktreeId, WorktreePresence},
};

/// Maximum bytes read from a linked worktree `.git` pointer file (`CS-37`).
const MAX_DOT_GIT_POINTER_BYTES: u64 = 4096;

impl WorktreeManager {
    /// List managed worktrees and sandboxes under [`Self::worktree_root`], classifying live and
    /// orphaned entries. When `filter_source` is `Some`, returns only entries forked from that
    /// canonical repository/workspace.
    pub fn list(
        &self,
        filter_source: Option<&Path>,
    ) -> Result<Vec<ManagedWorktreeEntry>, WorktreeError> {
        let filter_canonical =
            filter_source.map(|path| canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));

        let read_dir = match fs::read_dir(self.worktree_root()) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(WorktreeError::Io {
                    operation: "read worktree_root directory",
                    source,
                });
            }
        };

        let mut dir_entries = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(|source| WorktreeError::Io {
                operation: "iterate worktree_root",
                source,
            })?;
            dir_entries.push(entry);
        }
        dir_entries.sort_by_key(fs::DirEntry::file_name);

        let mut results = Vec::new();
        for entry in dir_entries {
            let name_os = entry.file_name();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if name_str == META_STORE_DIRNAME || name_str == TEMP_INDEX_DIRNAME {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let Ok(id) = WorktreeId::parse(name_str) else {
                continue;
            };
            if results.len() >= self.config.max_listed_worktrees {
                break;
            }

            let base_dir = canonicalize(&entry.path()).unwrap_or_else(|_| entry.path());
            let classified = self.classify_managed_dir(id, base_dir);
            if let Some(expected_source) = &filter_canonical {
                let matches_source = classified
                    .source_dir
                    .as_ref()
                    .is_some_and(|src| src == expected_source);
                if !matches_source {
                    continue;
                }
            }
            results.push(classified);
        }

        Ok(results)
    }

    /// Inspect the live working-tree status, branch movement, and change fingerprint of a
    /// worktree or snapshot sandbox.
    pub async fn status(
        &self,
        worktree_path: &Path,
        expected_branch: Option<&BranchName>,
        base_commit: Option<&CommitSha>,
    ) -> Result<WorktreeStatus, WorktreeError> {
        let resolved_path =
            canonicalize(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
        if !resolved_path.is_dir() {
            let fingerprint =
                ContentDigest::sha256_of(format!("missing:{}", resolved_path.display()).as_bytes());
            return Ok(WorktreeStatus {
                path: resolved_path,
                presence: WorktreePresence::Missing,
                branch: None,
                head_commit: None,
                dirty: false,
                staged_count: 0,
                unstaged_count: 0,
                untracked_count: 0,
                moved: false,
                off_branch: false,
                changed_files: Vec::new(),
                fingerprint,
            });
        }

        // Case 1: Git checkout or linked Git worktree.
        if resolved_path.join(".git").exists() {
            let repo = self.git.discover_repo(&resolved_path).await?;
            let head_commit = repo.head_commit;
            let current_branch = self.git.current_branch(&resolved_path).await?;
            let porcelain = self.git.status_porcelain(&resolved_path).await?;

            let branch_tip = if let Some(branch) = expected_branch {
                self.git
                    .resolve_ref_optional(&resolved_path, &branch.full_ref())
                    .await?
            } else {
                None
            };

            let moved = match (base_commit, branch_tip.as_ref()) {
                (Some(base), Some(tip)) => tip != base,
                (Some(base), None) => head_commit.as_ref().is_some_and(|head| head != base),
                (None, _) => false,
            };

            let off_branch = match expected_branch {
                Some(expected) => {
                    current_branch.as_ref() != Some(expected)
                        || branch_tip
                            .as_ref()
                            .is_some_and(|tip| head_commit.as_ref() != Some(tip))
                }
                None => current_branch.is_none(),
            };

            let dirty = porcelain.staged_count > 0
                || porcelain.unstaged_count > 0
                || porcelain.untracked_count > 0;
            let fingerprint = compute_git_status_fingerprint(
                &resolved_path,
                head_commit.as_ref(),
                branch_tip.as_ref(),
                &porcelain.raw_porcelain,
                &porcelain.changed_paths,
            );

            return Ok(WorktreeStatus {
                path: resolved_path,
                presence: WorktreePresence::GitCheckout,
                branch: current_branch,
                head_commit,
                dirty,
                staged_count: porcelain.staged_count,
                unstaged_count: porcelain.unstaged_count,
                untracked_count: porcelain.untracked_count,
                moved,
                off_branch,
                changed_files: porcelain.changed_paths,
                fingerprint,
            });
        }

        // Case 2: Reflink/snapshot sandbox strictly confined under `self.boundary` with a
        // non-symlink sibling `baseline.git`.
        if let Some((sandbox_id, git_dir)) =
            self.resolve_confined_snapshot_baseline(&resolved_path)?
        {
            self.git.ensure_no_unsafe_git_dir_config(&git_dir).await?;
            let meta = self.load_meta_record(&sandbox_id).ok().flatten();
            let baseline_tree = meta
                .as_ref()
                .and_then(|record| record.baseline_tree.as_ref());
            let current_tree = self
                .git
                .snapshot_tree_with_external_git_dir(
                    &git_dir,
                    &resolved_path,
                    &self.temp_index_dir(),
                    baseline_tree,
                    &[],
                )
                .await?;

            let (dirty, changed_files) = if let Some(base_tree) = baseline_tree {
                if base_tree == &current_tree {
                    (false, Vec::new())
                } else {
                    let names_out = self
                        .git
                        .run_with_git_dir(
                            &git_dir,
                            None,
                            "diff",
                            &os_args(&[
                                "diff",
                                "--name-only",
                                "-z",
                                "--no-ext-diff",
                                "--no-textconv",
                                base_tree.as_str(),
                                current_tree.as_str(),
                            ]),
                            GitRunOptions::default(),
                        )
                        .await?;
                    let names_out = crate::git::ensure_success("diff", names_out)?;
                    let files: Vec<String> = names_out
                        .stdout
                        .split(|byte| *byte == 0)
                        .filter(|slice| !slice.is_empty())
                        .map(|slice| String::from_utf8_lossy(slice).into_owned())
                        .collect();
                    (!files.is_empty(), files)
                }
            } else {
                (false, Vec::new())
            };

            let fingerprint =
                ContentDigest::sha256_of(format!("snapshot:{}", current_tree.as_str()).as_bytes());

            return Ok(WorktreeStatus {
                path: resolved_path,
                presence: WorktreePresence::SnapshotWorkspace,
                branch: meta.and_then(|record| record.branch),
                head_commit: None,
                dirty,
                staged_count: 0,
                unstaged_count: changed_files.len(),
                untracked_count: 0,
                moved: false,
                off_branch: false,
                changed_files,
                fingerprint,
            });
        }

        // Case 3: Plain non-git directory without baseline metadata.
        let fingerprint =
            ContentDigest::sha256_of(format!("plain:{}", resolved_path.display()).as_bytes());
        Ok(WorktreeStatus {
            path: resolved_path,
            presence: WorktreePresence::PlainDirectory,
            branch: None,
            head_commit: None,
            dirty: false,
            staged_count: 0,
            unstaged_count: 0,
            untracked_count: 0,
            moved: false,
            off_branch: false,
            changed_files: Vec::new(),
            fingerprint,
        })
    }

    fn resolve_confined_snapshot_baseline(
        &self,
        resolved_path: &Path,
    ) -> Result<Option<(WorktreeId, PathBuf)>, WorktreeError> {
        if !resolved_path.is_absolute() {
            return Ok(None);
        }
        let Ok(contained_ws) = self.boundary.resolve(resolved_path) else {
            return Ok(None);
        };
        if contained_ws.absolute.file_name() != Some(OsStr::new(SANDBOX_WORKSPACE_DIRNAME)) {
            return Ok(None);
        }
        let Some(base_dir) = contained_ws.absolute.parent() else {
            return Ok(None);
        };
        if base_dir.parent() != Some(self.worktree_root()) {
            return Ok(None);
        }
        let Ok(base_meta) = fs::symlink_metadata(base_dir) else {
            return Ok(None);
        };
        if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
            return Ok(None);
        }
        let Some(base_name) = base_dir.file_name().and_then(OsStr::to_str) else {
            return Ok(None);
        };
        if base_name == META_STORE_DIRNAME || base_name == TEMP_INDEX_DIRNAME {
            return Ok(None);
        }
        let Ok(worktree_id) = WorktreeId::parse(base_name) else {
            return Ok(None);
        };

        let baseline_git = base_dir.join(SANDBOX_BASELINE_GIT_DIRNAME);
        match fs::symlink_metadata(&baseline_git) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WorktreeError::SymlinkRejected {
                        path: baseline_git,
                        reason: "sandbox baseline.git must not be a symlink".to_owned(),
                    });
                }
                if !meta.is_dir() {
                    return Ok(None);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(WorktreeError::Io {
                    operation: "stat sandbox baseline.git",
                    source,
                });
            }
        }
        let contained_git = self.boundary.resolve(&baseline_git)?;
        Ok(Some((worktree_id, contained_git.absolute)))
    }

    pub(crate) fn classify_managed_dir(
        &self,
        id: WorktreeId,
        base_dir: PathBuf,
    ) -> ManagedWorktreeEntry {
        let meta = self.load_meta_record(&id).ok().flatten();

        let owner_file = base_dir.join(ISOLATION_OWNER_FILENAME);
        let workspace_subdir = base_dir.join(SANDBOX_WORKSPACE_DIRNAME);
        let baseline_git = base_dir.join(SANDBOX_BASELINE_GIT_DIRNAME);

        let owner_exists = fs::symlink_metadata(&owner_file)
            .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_file());
        let workspace_is_dir = fs::symlink_metadata(&workspace_subdir)
            .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_dir());
        let baseline_git_is_dir = fs::symlink_metadata(&baseline_git)
            .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_dir());

        // 1. Task-isolation sandbox.
        if owner_exists
            || meta
                .as_ref()
                .is_some_and(|record| record.kind == ManagedWorktreeKind::TaskIsolation)
        {
            let liveness = check_owner_liveness(&base_dir);
            let orphan_reason = match liveness {
                OwnerLiveness::Live => None,
                OwnerLiveness::Dead => {
                    Some("task-isolation leftover (owner process is no longer live)".to_owned())
                }
                OwnerLiveness::MissingOrMalformed => {
                    Some("task-isolation leftover (missing or malformed owner marker)".to_owned())
                }
            };
            let path = if workspace_is_dir {
                workspace_subdir
            } else {
                base_dir.clone()
            };
            // Only populate external-repo provenance from protected `.oms-meta/<id>.json` or a
            // verified `<parent_gitdir>/gitdir` back-pointer (never from untrusted in-directory
            // sidecar files).
            let (source_dir, branch) = if let Some(record) = meta.as_ref() {
                let trusted_source =
                    canonicalize(&record.source_dir).unwrap_or_else(|_| record.source_dir.clone());
                (Some(trusted_source), record.branch.clone())
            } else if let Some(verified) = verify_worktree_dir_link(&path) {
                let branch = read_head_branch(&verified.parent_gitdir.join("HEAD"));
                (Some(verified.parent_repo), branch)
            } else {
                (None, None)
            };
            return ManagedWorktreeEntry {
                id,
                path,
                base_dir,
                kind: ManagedWorktreeKind::TaskIsolation,
                source_dir,
                branch,
                reflink_status: meta.and_then(|record| record.reflink_status),
                orphan_reason,
            };
        }

        // 2. Managed ReflinkCopy snapshot sandbox.
        if workspace_is_dir
            && (baseline_git_is_dir
                || meta
                    .as_ref()
                    .is_some_and(|record| record.kind == ManagedWorktreeKind::SnapshotSandbox))
        {
            let source_dir = meta.as_ref().map(|record| {
                canonicalize(&record.source_dir).unwrap_or_else(|_| record.source_dir.clone())
            });
            let orphan_reason = match &source_dir {
                Some(src) if !src.is_dir() => Some("source workspace missing".to_owned()),
                None => Some("missing snapshot provenance metadata".to_owned()),
                Some(_) => None,
            };
            return ManagedWorktreeEntry {
                id,
                path: workspace_subdir,
                base_dir,
                kind: ManagedWorktreeKind::SnapshotSandbox,
                source_dir,
                branch: meta.as_ref().and_then(|record| record.branch.clone()),
                reflink_status: meta.and_then(|record| record.reflink_status),
                orphan_reason,
            };
        }

        // 3. Linked Git worktree (`.git` pointer file).
        let dot_git = base_dir.join(".git");
        if fs::symlink_metadata(&dot_git)
            .is_ok_and(|stat| !stat.file_type().is_symlink() && stat.is_file())
        {
            return classify_git_worktree_entry(id, base_dir, &dot_git, meta.as_ref());
        }

        // 4. Empty or unrecognized stray directory.
        let is_empty = fs::read_dir(&base_dir)
            .ok()
            .and_then(|mut iter| iter.next())
            .is_none();
        if is_empty {
            ManagedWorktreeEntry {
                id,
                path: base_dir.clone(),
                base_dir,
                kind: ManagedWorktreeKind::Empty,
                source_dir: None,
                branch: None,
                reflink_status: None,
                orphan_reason: Some("empty directory".to_owned()),
            }
        } else {
            ManagedWorktreeEntry {
                id,
                path: base_dir.clone(),
                base_dir,
                kind: ManagedWorktreeKind::Stray,
                source_dir: None,
                branch: None,
                reflink_status: None,
                orphan_reason: Some("unrecognized directory under worktree root".to_owned()),
            }
        }
    }
}

fn classify_git_worktree_entry(
    id: WorktreeId,
    base_dir: PathBuf,
    dot_git: &Path,
    meta: Option<&WorktreeMetaRecord>,
) -> ManagedWorktreeEntry {
    let contents = match read_bounded_small_text(dot_git, MAX_DOT_GIT_POINTER_BYTES) {
        Ok(text) => text,
        Err(err) => {
            return ManagedWorktreeEntry {
                id,
                path: base_dir.clone(),
                base_dir,
                kind: ManagedWorktreeKind::GitWorktree,
                source_dir: meta.map(|record| record.source_dir.clone()),
                branch: meta.and_then(|record| record.branch.clone()),
                reflink_status: None,
                orphan_reason: Some(format!("cannot read `.git` pointer file: {err}")),
            };
        }
    };

    let Some(gitdir_raw) = contents.lines().find_map(|line| {
        line.trim()
            .strip_prefix("gitdir:")
            .map(|rest| rest.trim().to_owned())
    }) else {
        return ManagedWorktreeEntry {
            id,
            path: base_dir.clone(),
            base_dir,
            kind: ManagedWorktreeKind::GitWorktree,
            source_dir: meta.map(|record| record.source_dir.clone()),
            branch: meta.and_then(|record| record.branch.clone()),
            reflink_status: None,
            orphan_reason: Some(
                "malformed `.git` pointer file (missing `gitdir:` line)".to_owned(),
            ),
        };
    };

    let parent_gitdir_path = if Path::new(&gitdir_raw).is_absolute() {
        PathBuf::from(&gitdir_raw)
    } else {
        base_dir.join(&gitdir_raw)
    };
    let verified_parent_repo = verify_git_worktree_link(&parent_gitdir_path, dot_git);
    let parent_gitdir = canonicalize(&parent_gitdir_path).unwrap_or(parent_gitdir_path);

    let (source_dir, branch, orphan_reason) = if let Some(record) = meta {
        // Trust OMS's protected `.oms-meta/<id>.json` provenance ahead of the mutable `.git`
        // pointer inside the worktree so tampering with `.git` cannot redirect `list`/`remove`
        // onto another repository or sibling worktree.
        let trusted_source =
            canonicalize(&record.source_dir).unwrap_or_else(|_| record.source_dir.clone());
        let pointer_matches_provenance = verified_parent_repo
            .as_deref()
            .is_some_and(|verified| verified == trusted_source.as_path());

        let branch = if pointer_matches_provenance {
            read_head_branch(&parent_gitdir.join("HEAD")).or_else(|| record.branch.clone())
        } else {
            record.branch.clone()
        };

        let orphan_reason = if !trusted_source.is_dir() {
            Some("parent repository directory missing".to_owned())
        } else if !parent_gitdir.is_dir() {
            Some("parent repo no longer tracks this worktree".to_owned())
        } else if !pointer_matches_provenance {
            Some(
                "`.git` pointer does not match recorded parent repository provenance or back-pointer"
                    .to_owned(),
            )
        } else {
            None
        };

        (Some(trusted_source), branch, orphan_reason)
    } else if let Some(verified_repo) = verified_parent_repo {
        let branch = read_head_branch(&parent_gitdir.join("HEAD"));
        (Some(verified_repo), branch, None)
    } else {
        // Never attribute an unverified `.git` pointer (missing `.oms-meta` and failing
        // `<repo>/.git/worktrees` parentage or `<parent_gitdir>/gitdir` back-pointer verification)
        // to an external repository, so `list` and `remove` cannot mutate unrelated repos.
        (
            None,
            None,
            Some(
                "unverified `.git` pointer (missing provenance metadata and worktree back-pointer verification failed)"
                    .to_owned(),
            ),
        )
    };

    ManagedWorktreeEntry {
        id,
        path: base_dir.clone(),
        base_dir,
        kind: ManagedWorktreeKind::GitWorktree,
        source_dir,
        branch,
        reflink_status: None,
        orphan_reason,
    }
}

/// Verified parent repository and admin gitdir for a linked Git worktree directory.
pub(crate) struct VerifiedWorktreeLink {
    pub(crate) parent_repo: PathBuf,
    pub(crate) parent_gitdir: PathBuf,
}

/// Inspect `worktree_dir/.git` and verify that it is a non-symlink regular file pointing to a
/// real `<parent_repo>/.git/worktrees/<name>` directory whose `gitdir` back-pointer resolves back
/// to `worktree_dir/.git`.
pub(crate) fn verify_worktree_dir_link(worktree_dir: &Path) -> Option<VerifiedWorktreeLink> {
    let wt_meta = fs::symlink_metadata(worktree_dir).ok()?;
    if wt_meta.file_type().is_symlink() || !wt_meta.is_dir() {
        return None;
    }
    let dot_git = worktree_dir.join(".git");
    let contents = read_bounded_small_text(&dot_git, MAX_DOT_GIT_POINTER_BYTES).ok()?;
    let gitdir_raw = contents.lines().find_map(|line| {
        line.trim()
            .strip_prefix("gitdir:")
            .map(|rest| rest.trim().to_owned())
    })?;
    let parent_gitdir_path = if Path::new(&gitdir_raw).is_absolute() {
        PathBuf::from(&gitdir_raw)
    } else {
        worktree_dir.join(&gitdir_raw)
    };
    let parent_repo = verify_git_worktree_link(&parent_gitdir_path, &dot_git)?;
    let parent_gitdir = canonicalize(&parent_gitdir_path).ok()?;
    Some(VerifiedWorktreeLink {
        parent_repo,
        parent_gitdir,
    })
}

/// Verify that `worktree_dir` is a genuine linked Git worktree belonging to `expected_parent_repo`.
pub(crate) fn verify_worktree_belongs_to_repo(
    worktree_dir: &Path,
    expected_parent_repo: &Path,
) -> bool {
    let Ok(canonical_expected) = canonicalize(expected_parent_repo) else {
        return false;
    };
    verify_worktree_dir_link(worktree_dir)
        .is_some_and(|link| link.parent_repo == canonical_expected)
}

/// Verify that `parent_gitdir_path` is a real linked-worktree admin directory directly under
/// `<repo>/.git/worktrees/` whose `gitdir` back-pointer resolves back to `dot_git`.
fn verify_git_worktree_link(parent_gitdir_path: &Path, dot_git: &Path) -> Option<PathBuf> {
    let raw_meta = fs::symlink_metadata(parent_gitdir_path).ok()?;
    if raw_meta.file_type().is_symlink() || !raw_meta.is_dir() {
        return None;
    }
    let parent_gitdir = canonicalize(parent_gitdir_path).ok()?;
    let worktrees_dir = parent_gitdir.parent()?;
    if worktrees_dir.file_name() != Some(OsStr::new("worktrees")) {
        return None;
    }
    let repo_dot_git = worktrees_dir.parent()?;
    if repo_dot_git.file_name() != Some(OsStr::new(".git")) {
        return None;
    }
    let repo_dot_git_meta = fs::symlink_metadata(repo_dot_git).ok()?;
    if repo_dot_git_meta.file_type().is_symlink() || !repo_dot_git_meta.is_dir() {
        return None;
    }
    let parent_repo = repo_dot_git.parent()?;
    if !parent_repo.is_dir() {
        return None;
    }
    let expected_worktrees = canonicalize(&parent_repo.join(".git").join("worktrees")).ok()?;
    let actual_worktrees = canonicalize(worktrees_dir).ok()?;
    if actual_worktrees != expected_worktrees {
        return None;
    }

    let back_raw =
        read_bounded_small_text(&parent_gitdir.join("gitdir"), MAX_DOT_GIT_POINTER_BYTES).ok()?;
    let back_trimmed = back_raw.trim();
    if back_trimmed.is_empty() {
        return None;
    }
    let back_path = if Path::new(back_trimmed).is_absolute() {
        PathBuf::from(back_trimmed)
    } else {
        parent_gitdir.join(back_trimmed)
    };
    let canonical_back = canonicalize(&back_path).ok()?;
    let canonical_dot_git = canonicalize(dot_git).ok()?;
    if canonical_back != canonical_dot_git {
        return None;
    }

    Some(canonicalize(parent_repo).unwrap_or_else(|_| parent_repo.to_path_buf()))
}

fn read_head_branch(head_path: &Path) -> Option<BranchName> {
    let text = read_bounded_small_text(head_path, MAX_DOT_GIT_POINTER_BYTES).ok()?;
    let trimmed = text.trim();
    let branch_str = trimmed.strip_prefix("ref: refs/heads/")?;
    BranchName::parse(branch_str).ok()
}

fn read_bounded_small_text(path: &Path, limit: u64) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular non-symlink file",
        ));
    }
    if meta.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded inspection limit",
        ));
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded inspection limit",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file is not valid UTF-8"))
}

fn compute_git_status_fingerprint(
    worktree_path: &Path,
    head: Option<&CommitSha>,
    branch_tip: Option<&CommitSha>,
    raw_porcelain: &str,
    changed_paths: &[String],
) -> ContentDigest {
    let mut material = String::new();
    if let Some(sha) = head {
        material.push_str(sha.as_str());
    }
    material.push('\0');
    if let Some(tip) = branch_tip {
        material.push_str(tip.as_str());
    }
    material.push('\0');
    material.push_str(raw_porcelain);
    for rel in changed_paths {
        material.push('\0');
        material.push_str(rel);
        material.push(':');
        if let Ok(meta) = fs::symlink_metadata(worktree_path.join(rel)) {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |dur| dur.as_nanos());
            if write!(&mut material, "{}:{mtime}", meta.len()).is_err() {
                // Writing into an in-memory String cannot fail.
            }
        } else {
            material.push('-');
        }
    }
    ContentDigest::sha256_of(material.as_bytes())
}
