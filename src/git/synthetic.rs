//! Temporary-index synthetic tree snapshotting, unified tree diffing, synthetic commit creation,
//! and safe `git apply` execution.

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use oms_platform_user::canonicalize;

use super::{
    GitOutput, GitRunOptions, GitRunner, ensure_success, os_args, private_store_args,
    private_store_env,
};
use crate::{error::WorktreeError, types::CommitSha};

/// Monotonic sequence counter to disambiguate temporary `GIT_INDEX_FILE` paths (`CS-21`).
static NEXT_TEMP_INDEX_SEQ: AtomicU64 = AtomicU64::new(1);

/// Author/committer identity passed to `git commit-tree` when synthesizing branch commits.
#[derive(Debug, Clone)]
pub(crate) struct CommitIdentity<'a> {
    pub(crate) author_name: &'a str,
    pub(crate) author_email: &'a str,
    pub(crate) timestamp_secs: u64,
}

/// Parameters for synthesizing a detached commit object via a temporary `GIT_INDEX_FILE`.
#[derive(Debug, Clone)]
pub(crate) struct SyntheticCommitRequest<'a> {
    pub(crate) repo_dir: &'a Path,
    pub(crate) temp_dir: &'a Path,
    pub(crate) parent_commit: &'a CommitSha,
    pub(crate) patch_text: &'a str,
    pub(crate) commit_message: &'a str,
    pub(crate) identity: &'a CommitIdentity<'a>,
    pub(crate) allow_three_way: bool,
}

impl GitRunner {
    /// Initialize a private bare Git store used as a baseline diff engine for `ReflinkCopy`
    /// sandboxes (leaves zero `.git` directory inside the sandbox workspace itself).
    pub(crate) async fn init_bare_baseline_store(
        &self,
        git_dir: &Path,
    ) -> Result<(), WorktreeError> {
        let mut args: Vec<OsString> = private_store_args().collect();
        args.extend(os_args(&["init", "--bare", "--quiet"]));
        args.push(git_dir.as_os_str().to_os_string());
        let output = self
            .run_raw("init", &args, &private_store_env(), None, None)
            .await?;
        ensure_success("init", output)?;
        Ok(())
    }

    /// Snapshot the full working tree of `repo_dir` into a tree OID via a temporary
    /// `GIT_INDEX_FILE`, leaving any real `.git/index` completely untouched.
    ///
    /// Seeds the temporary index with `git read-tree HEAD` when `HEAD` exists so tracked files
    /// that match `.gitignore` patterns are preserved instead of generating phantom deletions.
    pub(crate) async fn snapshot_tree_in_git_repo(
        &self,
        repo_dir: &Path,
        temp_dir: &Path,
    ) -> Result<CommitSha, WorktreeError> {
        self.ensure_no_unsafe_repo_config(repo_dir).await?;
        let temp_index = next_temp_index_path(temp_dir);
        let index_env = vec![(
            "GIT_INDEX_FILE".to_owned(),
            temp_index.to_string_lossy().into_owned(),
        )];
        let result = async {
            if let Some(head_commit) = self.resolve_head(repo_dir).await? {
                self.run_checked(
                    repo_dir,
                    "read-tree",
                    &os_args(&["read-tree", head_commit.as_str()]),
                    &index_env,
                    None,
                    None,
                )
                .await?;
            }
            self.run_checked(
                repo_dir,
                "add",
                &os_args(&["add", "--all", "--", "."]),
                &index_env,
                None,
                None,
            )
            .await?;
            let tree_out = self
                .run_checked(
                    repo_dir,
                    "write-tree",
                    &os_args(&["write-tree"]),
                    &index_env,
                    None,
                    None,
                )
                .await?;
            CommitSha::parse(String::from_utf8_lossy(&tree_out.stdout).trim())
        }
        .await;
        remove_temp_file_best_effort(&temp_index);
        result
    }

    /// Snapshot `work_tree` into a tree OID inside an external private `git_dir` (for `ReflinkCopy`
    /// sandboxes without `.git` inside the workspace).
    ///
    /// When `seed_tree` is `Some`, initializes the temporary index with `git read-tree <seed_tree>`
    /// so tracked-but-gitignored files recorded in the baseline stay tracked across subsequent
    /// edits and deletions. When `force_add_paths` is non-empty (at initial baseline capture from a
    /// Git source), force-stages any listed paths that exist inside `work_tree`.
    pub(crate) async fn snapshot_tree_with_external_git_dir(
        &self,
        git_dir: &Path,
        work_tree: &Path,
        temp_dir: &Path,
        seed_tree: Option<&CommitSha>,
        force_add_paths: &[String],
    ) -> Result<CommitSha, WorktreeError> {
        self.ensure_no_unsafe_git_dir_config(git_dir).await?;
        let temp_index = next_temp_index_path(temp_dir);
        let index_env = vec![(
            "GIT_INDEX_FILE".to_owned(),
            temp_index.to_string_lossy().into_owned(),
        )];
        let result = async {
            let opts = GitRunOptions {
                extra_env: &index_env,
                stdin_bytes: None,
                max_output_bytes: None,
            };
            if let Some(baseline) = seed_tree {
                let read_out = self
                    .run_with_git_dir(
                        git_dir,
                        Some(work_tree),
                        "read-tree",
                        &os_args(&["read-tree", baseline.as_str()]),
                        opts.clone(),
                    )
                    .await?;
                ensure_success("read-tree", read_out)?;
            }
            let add_out = self
                .run_with_git_dir(
                    git_dir,
                    Some(work_tree),
                    "add",
                    &os_args(&["add", "--all", "--", "."]),
                    opts.clone(),
                )
                .await?;
            ensure_success("add", add_out)?;

            let mut force_stdin = Vec::new();
            for rel in force_add_paths {
                if fs::symlink_metadata(work_tree.join(rel)).is_ok() {
                    force_stdin.extend_from_slice(rel.as_bytes());
                    force_stdin.push(0);
                }
            }
            if !force_stdin.is_empty() {
                let mut literal_env = index_env.clone();
                literal_env.push(("GIT_LITERAL_PATHSPECS".to_owned(), "1".to_owned()));
                let force_out = self
                    .run_with_git_dir(
                        git_dir,
                        Some(work_tree),
                        "add",
                        &os_args(&["add", "-f", "--pathspec-from-file=-", "--pathspec-file-nul"]),
                        GitRunOptions {
                            extra_env: &literal_env,
                            stdin_bytes: Some(&force_stdin),
                            max_output_bytes: None,
                        },
                    )
                    .await?;
                ensure_success("add", force_out)?;
            }

            let tree_out = self
                .run_with_git_dir(
                    git_dir,
                    Some(work_tree),
                    "write-tree",
                    &os_args(&["write-tree"]),
                    opts,
                )
                .await?;
            let tree_out = ensure_success("write-tree", tree_out)?;
            CommitSha::parse(String::from_utf8_lossy(&tree_out.stdout).trim())
        }
        .await;
        remove_temp_file_best_effort(&temp_index);
        result
    }

    /// Compute a unified patch (`git diff --binary --no-color --no-ext-diff --no-textconv`)
    /// between two tree OIDs in a Git repository.
    pub(crate) async fn diff_trees_in_repo(
        &self,
        repo_dir: &Path,
        baseline_tree: &CommitSha,
        current_tree: &CommitSha,
        max_patch_bytes: usize,
    ) -> Result<String, WorktreeError> {
        let output = self
            .run_checked(
                repo_dir,
                "diff",
                &os_args(&[
                    "diff",
                    "--binary",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    baseline_tree.as_str(),
                    current_tree.as_str(),
                ]),
                &[],
                None,
                Some(max_patch_bytes),
            )
            .await?;
        String::from_utf8(output.stdout).map_err(|_| WorktreeError::InvalidPatch {
            reason: "git diff output was not valid UTF-8".to_owned(),
        })
    }

    /// Compute a unified patch between two tree OIDs inside an external private `git_dir`.
    pub(crate) async fn diff_trees_with_external_git_dir(
        &self,
        git_dir: &Path,
        baseline_tree: &CommitSha,
        current_tree: &CommitSha,
        max_patch_bytes: usize,
    ) -> Result<String, WorktreeError> {
        self.ensure_no_unsafe_git_dir_config(git_dir).await?;
        let output = self
            .run_with_git_dir(
                git_dir,
                None,
                "diff",
                &os_args(&[
                    "diff",
                    "--binary",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    baseline_tree.as_str(),
                    current_tree.as_str(),
                ]),
                GitRunOptions {
                    extra_env: &[],
                    stdin_bytes: None,
                    max_output_bytes: Some(max_patch_bytes),
                },
            )
            .await?;
        let output = ensure_success("diff", output)?;
        String::from_utf8(output.stdout).map_err(|_| WorktreeError::InvalidPatch {
            reason: "git diff output was not valid UTF-8".to_owned(),
        })
    }

    /// Synthesize a commit object in `repo_dir` on top of `parent_commit` by applying `patch_text`
    /// into a temporary index (`GIT_INDEX_FILE`), without touching `repo_dir`'s working tree or
    /// real index.
    pub(crate) async fn commit_patch_synthetic(
        &self,
        request: SyntheticCommitRequest<'_>,
    ) -> Result<CommitSha, WorktreeError> {
        self.ensure_no_unsafe_repo_config(request.repo_dir).await?;
        let temp_index = next_temp_index_path(request.temp_dir);
        let index_env = vec![(
            "GIT_INDEX_FILE".to_owned(),
            temp_index.to_string_lossy().into_owned(),
        )];
        let result = async {
            self.run_checked(
                request.repo_dir,
                "read-tree",
                &os_args(&["read-tree", request.parent_commit.as_str()]),
                &index_env,
                None,
                None,
            )
            .await?;

            let plain_apply = self
                .run_in_dir(
                    request.repo_dir,
                    "apply",
                    &os_args(&["apply", "-p1", "--cached", "--whitespace=nowarn", "-"]),
                    &index_env,
                    Some(request.patch_text.as_bytes()),
                    None,
                )
                .await?;

            if !plain_apply.success {
                if request.allow_three_way {
                    self.run_checked(
                        request.repo_dir,
                        "read-tree",
                        &os_args(&["read-tree", request.parent_commit.as_str()]),
                        &index_env,
                        None,
                        None,
                    )
                    .await?;
                    self.run_checked(
                        request.repo_dir,
                        "apply",
                        &os_args(&[
                            "apply",
                            "-p1",
                            "--cached",
                            "--3way",
                            "--whitespace=nowarn",
                            "-",
                        ]),
                        &index_env,
                        Some(request.patch_text.as_bytes()),
                        None,
                    )
                    .await?;
                } else {
                    ensure_success("apply", plain_apply)?;
                }
            }

            let tree_out = self
                .run_checked(
                    request.repo_dir,
                    "write-tree",
                    &os_args(&["write-tree"]),
                    &index_env,
                    None,
                    None,
                )
                .await?;
            let tree_sha = CommitSha::parse(String::from_utf8_lossy(&tree_out.stdout).trim())?;

            let commit_date = format!("{} +0000", request.identity.timestamp_secs);
            let commit_env = vec![
                (
                    "GIT_AUTHOR_NAME".to_owned(),
                    request.identity.author_name.to_owned(),
                ),
                (
                    "GIT_AUTHOR_EMAIL".to_owned(),
                    request.identity.author_email.to_owned(),
                ),
                ("GIT_AUTHOR_DATE".to_owned(), commit_date.clone()),
                (
                    "GIT_COMMITTER_NAME".to_owned(),
                    request.identity.author_name.to_owned(),
                ),
                (
                    "GIT_COMMITTER_EMAIL".to_owned(),
                    request.identity.author_email.to_owned(),
                ),
                ("GIT_COMMITTER_DATE".to_owned(), commit_date),
            ];

            let commit_out = self
                .run_checked(
                    request.repo_dir,
                    "commit-tree",
                    &os_args(&[
                        "commit-tree",
                        tree_sha.as_str(),
                        "-p",
                        request.parent_commit.as_str(),
                        "-F",
                        "-",
                    ]),
                    &commit_env,
                    Some(request.commit_message.as_bytes()),
                    None,
                )
                .await?;
            CommitSha::parse(String::from_utf8_lossy(&commit_out.stdout).trim())
        }
        .await;
        remove_temp_file_best_effort(&temp_index);
        result
    }

    /// Run `git apply` (or `--check` / `--reverse --check`) in `target_dir`, setting
    /// `GIT_CEILING_DIRECTORIES` to `target_dir.parent()` so an unrelated outer Git repository
    /// cannot be picked up accidentally, inspecting repository config under that exact same
    /// environment, and refusing bare or git-dir-layout target directories fail-closed.
    pub(crate) async fn run_apply(
        &self,
        target_dir: &Path,
        patch_bytes: &[u8],
        check_only: bool,
        reverse: bool,
    ) -> Result<GitOutput, WorktreeError> {
        let mut extra_env = Vec::new();
        if let Some(parent) = target_dir.parent() {
            if let Ok(ceiling) = env::join_paths([parent]) {
                if let Ok(text) = ceiling.into_string() {
                    extra_env.push(("GIT_CEILING_DIRECTORIES".to_owned(), text));
                }
            }
        }

        self.ensure_no_unsafe_repo_config_with_env(target_dir, &extra_env)
            .await?;

        let probe = self
            .run_in_dir(
                target_dir,
                "rev-parse",
                &os_args(&[
                    "rev-parse",
                    "--is-bare-repository",
                    "--is-inside-git-dir",
                    "--is-inside-work-tree",
                    "--git-dir",
                ]),
                &extra_env,
                None,
                None,
            )
            .await?;
        if probe.success {
            let stdout = String::from_utf8_lossy(&probe.stdout);
            let mut lines = stdout.lines().map(str::trim);
            let is_bare = lines
                .next()
                .is_some_and(|val| val.eq_ignore_ascii_case("true"));
            let is_inside_git_dir = lines
                .next()
                .is_some_and(|val| val.eq_ignore_ascii_case("true"));
            let is_inside_work_tree = lines
                .next()
                .is_some_and(|val| val.eq_ignore_ascii_case("true"));
            let raw_git_dir = lines.next().unwrap_or("");
            let git_dir_is_target = if raw_git_dir.is_empty() {
                false
            } else {
                let resolved_git_dir = if Path::new(raw_git_dir).is_absolute() {
                    PathBuf::from(raw_git_dir)
                } else {
                    target_dir.join(raw_git_dir)
                };
                match (canonicalize(&resolved_git_dir), canonicalize(target_dir)) {
                    (Ok(real_git), Ok(real_target)) => real_git == real_target,
                    _ => raw_git_dir == ".",
                }
            };
            if is_bare || is_inside_git_dir || !is_inside_work_tree || git_dir_is_target {
                return Err(WorktreeError::BareRepository {
                    path: target_dir.to_path_buf(),
                });
            }
        }

        // Outside a repository nothing says that `core.autocrlf` of the user is meant for the files.
        let mut args = if probe.success {
            Vec::new()
        } else {
            os_args(&["-c", "core.autocrlf=false"])
        };
        args.extend(os_args(&["apply", "-p1", "--whitespace=nowarn"]));
        if reverse {
            args.push(OsString::from("--reverse"));
        }
        if check_only {
            args.push(OsString::from("--check"));
        }
        args.push(OsString::from("-"));

        self.run_in_dir(
            target_dir,
            "apply",
            &args,
            &extra_env,
            Some(patch_bytes),
            None,
        )
        .await
    }
}

fn next_temp_index_path(temp_dir: &Path) -> PathBuf {
    let seq = NEXT_TEMP_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
    temp_dir.join(format!(".oms-wt-index-{}-{seq}", std::process::id()))
}

fn remove_temp_file_best_effort(path: &Path) {
    if fs::remove_file(path).is_err() {
        // Temp index may never have been created if an earlier git step failed.
    }
}
