//! Clean-environment, bounded async Git subprocess runner and repository query helpers.
//!
//! All Git invocations:
//! - Run via [`oms_confinement::spawn_clean_env`] + [`oms_confinement::capture_output`] (`CS-19`,
//!   `CS-37`) with strict timeouts and bounded stdout/stderr ceilings.
//! - Clear the ambient process environment so API keys and tokens never reach Git (`CS-54`, `R19`).
//! - Override repository-level hook/fsmonitor/protocol execution so hostile repositories cannot
//!   execute arbitrary code during worktree inspection or patching.
//! - Leave the user's global and system Git config active, except for the private stores of
//!   snapshot sandboxes: line endings, LFS filters, and the ignore file are configured there.
//! - Redact sensitive credentials from stderr before surfacing errors (`CS-55`).

mod porcelain;
mod synthetic;

use std::{
    env,
    ffi::OsString,
    fs,
    future::pending,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_confinement::{
    CHILD_LOCALE, CaptureEnd, StdioConfig, capture_output, default_search_path, spawn_clean_env,
};
use oms_platform_user::canonicalize;
use tokio::io::AsyncWriteExt as _;

pub(crate) use self::{
    porcelain::{
        PorcelainStatus, PorcelainWorktree, parse_porcelain_status, parse_worktree_porcelain,
    },
    synthetic::{CommitIdentity, SyntheticCommitRequest},
};
use crate::{
    error::{WorktreeError, redact_sensitive_text},
    types::{BranchName, CommitSha},
};

/// Default per-command Git timeout (`30 seconds`, `CS-37`).
pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default ceiling on captured stdout + stderr from a Git subprocess (`16 MiB`, `CS-37`).
pub const DEFAULT_MAX_GIT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Limit for commands that write or delete a whole working tree, which takes minutes in a large
/// repository.
const WORKING_TREE_TIMEOUT: Duration = Duration::from_mins(30);

const GIT_PROGRAM_NAME: &str = if cfg!(windows) { "git.exe" } else { "git" };

/// Regex matching repo- or worktree-scoped Git config keys capable of code execution or working
/// tree redirection (`CS-34`).
///
/// `hook.<name>.command` runs without a file in the hooks directory since Git 2.54, so
/// `core.hooksPath` does not stop it. The `lfs` keys name programs that the user's own LFS filter
/// would start.
const UNSAFE_GIT_CONFIG_REGEX: &str = r"^(filter\.|merge\..+\.driver$|core\.worktree$|hook\..+\.command$|lfs\..+\.(path|clean|smudge)$)";

/// Safe Git `-c` overrides placed before the subcommand so hostile `.git/config` cannot run hooks,
/// filesystem monitors, external diff programs, background GC, or GPG pinentry, `git-lfs` uses only
/// objects it already has, and non-ASCII paths and the diff format remain deterministic whatever
/// the repository or the user configured.
const SAFE_GIT_CONFIG_ARGS: [&str; 38] = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    if cfg!(windows) {
        // No drive or directory can have this path; prevents another user from creating `C:\dev`.
        "core.hooksPath=?:/none"
    } else {
        "core.hooksPath=/dev/null"
    },
    "-c",
    "core.quotePath=false",
    "-c",
    "core.pager=cat",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "diff.external=",
    "-c",
    "diff.srcPrefix=a/",
    "-c",
    "diff.dstPrefix=b/",
    "-c",
    "diff.context=3",
    "-c",
    "diff.submodule=short",
    "-c",
    "maintenance.autoDetach=false",
    "-c",
    "gc.autoDetach=false",
    "-c",
    "gc.auto=0",
    "-c",
    "commit.gpgSign=false",
    "-c",
    "tag.gpgSign=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "core.safecrlf=false",
    "-c",
    "lfs.url=file:///dev/null",
];

/// Further overrides for the private store of a snapshot sandbox, which records the exact bytes of
/// a copied workspace.
const PRIVATE_STORE_CONFIG_ARGS: [&str; 6] = [
    "-c",
    "core.excludesFile=",
    "-c",
    "core.attributesFile=",
    "-c",
    "core.autocrlf=false",
];

/// Validated `git` executable path resolved outside untrusted workspaces.
#[derive(Debug, Clone)]
pub(crate) struct GitRunner {
    program: PathBuf,
    search_path: String,
    timeout: Duration,
    max_output_bytes: usize,
}

/// Raw stdout/stderr and exit code returned by a completed Git invocation.
#[derive(Debug, Clone)]
pub(crate) struct GitOutput {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) success: bool,
}

/// Optional I/O and environment overrides for a single Git subprocess invocation.
#[derive(Debug, Clone, Default)]
pub(crate) struct GitRunOptions<'a> {
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) stdin_bytes: Option<&'a [u8]>,
    pub(crate) max_output_bytes: Option<usize>,
}

/// Discovered repository metadata for a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoInfo {
    pub(crate) repo_root: PathBuf,
    pub(crate) primary_root: PathBuf,
    pub(crate) common_dir: PathBuf,
    pub(crate) head_commit: Option<CommitSha>,
}

impl GitRunner {
    /// Resolve `git` safely, rejecting executables inside `excluded_roots`.
    pub(crate) fn discover(
        explicit_program: Option<&Path>,
        excluded_roots: &[&Path],
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<Self, WorktreeError> {
        let excluded: Vec<PathBuf> = excluded_roots
            .iter()
            .filter_map(|root| canonicalize(root).ok())
            .collect();

        let is_outside_excluded = |candidate: &Path| {
            canonicalize(candidate)
                .is_ok_and(|real| !excluded.iter().any(|forbidden| real.starts_with(forbidden)))
        };

        let host_path =
            env::var_os("PATH").unwrap_or_else(|| OsString::from(default_search_path()));
        let safe_folders: Vec<PathBuf> = env::split_paths(&host_path)
            .filter(|folder| folder.is_absolute() && is_outside_excluded(folder))
            .collect();

        let search_path = env::join_paths(&safe_folders)
            .ok()
            .and_then(|joined| joined.into_string().ok())
            .filter(|text| !text.is_empty())
            .unwrap_or_else(default_search_path);

        let program = if let Some(explicit) = explicit_program {
            if !explicit.is_file() {
                return Err(WorktreeError::GitNotFound);
            }
            canonicalize(explicit).map_err(|source| WorktreeError::Io {
                operation: "canonicalize git binary",
                source,
            })?
        } else {
            let mut found = safe_folders
                .iter()
                .map(|folder| folder.join(GIT_PROGRAM_NAME))
                .find(|candidate| candidate.is_file() && is_outside_excluded(candidate));
            if found.is_none() {
                let fallback_path = default_search_path();
                found = env::split_paths(&fallback_path)
                    .map(|folder| folder.join(GIT_PROGRAM_NAME))
                    .find(|candidate| candidate.is_file() && is_outside_excluded(candidate));
            }
            let Some(resolved) = found else {
                return Err(WorktreeError::GitNotFound);
            };
            canonicalize(&resolved).unwrap_or(resolved)
        };

        Ok(Self {
            program,
            search_path,
            timeout,
            max_output_bytes,
        })
    }

    /// The same runner with enough time to write or delete a whole working tree.
    pub(crate) fn for_working_tree(&self) -> Self {
        Self {
            timeout: self.timeout.max(WORKING_TREE_TIMEOUT),
            ..self.clone()
        }
    }

    /// Execute `git -C <dir> <args>` with clean environment and bounded capture.
    pub(crate) async fn run_in_dir(
        &self,
        dir: &Path,
        subcommand: &str,
        args: &[OsString],
        extra_env: &[(String, String)],
        stdin_bytes: Option<&[u8]>,
        max_output_bytes: Option<usize>,
    ) -> Result<GitOutput, WorktreeError> {
        let mut full_args: Vec<OsString> = Vec::with_capacity(
            SAFE_GIT_CONFIG_ARGS
                .len()
                .saturating_add(args.len())
                .saturating_add(2),
        );
        for setting in SAFE_GIT_CONFIG_ARGS {
            full_args.push(OsString::from(setting));
        }
        full_args.push(OsString::from("-C"));
        full_args.push(dir.as_os_str().to_os_string());
        full_args.extend(args.iter().cloned());

        self.run_raw(
            subcommand,
            &full_args,
            extra_env,
            stdin_bytes,
            max_output_bytes,
        )
        .await
    }

    /// Execute `git --git-dir <git_dir> --work-tree <work_tree> <args>` on a private store, without
    /// the user's config.
    pub(crate) async fn run_with_git_dir(
        &self,
        git_dir: &Path,
        work_tree: Option<&Path>,
        subcommand: &str,
        args: &[OsString],
        options: GitRunOptions<'_>,
    ) -> Result<GitOutput, WorktreeError> {
        let mut full_args: Vec<OsString> = Vec::with_capacity(
            SAFE_GIT_CONFIG_ARGS
                .len()
                .saturating_add(PRIVATE_STORE_CONFIG_ARGS.len())
                .saturating_add(args.len())
                .saturating_add(4),
        );
        full_args.extend(private_store_args());
        full_args.push(OsString::from("--git-dir"));
        full_args.push(git_dir.as_os_str().to_os_string());
        if let Some(tree) = work_tree {
            full_args.push(OsString::from("--work-tree"));
            full_args.push(tree.as_os_str().to_os_string());
        }
        full_args.extend(args.iter().cloned());

        let mut extra_env = private_store_env();
        extra_env.extend_from_slice(options.extra_env);
        self.run_raw(
            subcommand,
            &full_args,
            &extra_env,
            options.stdin_bytes,
            options.max_output_bytes,
        )
        .await
    }

    /// Execute `git <args>` with a minimal sanitized environment.
    pub(crate) async fn run_raw(
        &self,
        subcommand: &str,
        args: &[OsString],
        extra_env: &[(String, String)],
        stdin_bytes: Option<&[u8]>,
        max_output_bytes: Option<usize>,
    ) -> Result<GitOutput, WorktreeError> {
        let mut env_pairs = self.base_env();
        env_pairs.extend(extra_env.iter().cloned());

        let stdio = if stdin_bytes.is_some() {
            StdioConfig::Piped
        } else {
            StdioConfig::NullStdinPipedOutputs
        };
        let mut tree =
            spawn_clean_env(&self.program, args, None, &env_pairs, stdio).map_err(|source| {
                WorktreeError::Io {
                    operation: "spawn git",
                    source,
                }
            })?;

        let limit = max_output_bytes.unwrap_or(self.max_output_bytes);
        let stdin_pipe = tree.take_stdin();

        let write_future = async move {
            if let Some(mut pipe) = stdin_pipe {
                if let Some(payload) = stdin_bytes {
                    let write_res = pipe.write_all(payload).await;
                    let shutdown_res = pipe.shutdown().await;
                    drop(pipe);
                    return write_res.and(shutdown_res);
                }
                drop(pipe);
            }
            Ok(())
        };

        let (write_res, captured_res) = tokio::join!(
            write_future,
            capture_output(tree, self.timeout, limit, pending()),
        );

        let captured = captured_res.map_err(|source| WorktreeError::Io {
            operation: "capture git output",
            source,
        })?;

        match captured.end {
            CaptureEnd::TimedOut => Err(WorktreeError::GitTimeout {
                subcommand: subcommand.to_owned(),
                timeout_ms: u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX),
            }),
            CaptureEnd::Cancelled => Err(WorktreeError::GitCommandFailed {
                subcommand: subcommand.to_owned(),
                exit_code: None,
                stderr: "git command cancelled".to_owned(),
            }),
            CaptureEnd::Exited { status, .. } => {
                if captured.truncated {
                    return Err(WorktreeError::GitOutputLimitExceeded {
                        subcommand: subcommand.to_owned(),
                        max_bytes: limit,
                    });
                }
                if status.success() {
                    if let Err(err) = write_res {
                        if err.kind() != io::ErrorKind::BrokenPipe {
                            return Err(WorktreeError::Io {
                                operation: "write git stdin",
                                source: err,
                            });
                        }
                    }
                }
                Ok(GitOutput {
                    stdout: captured.stdout,
                    stderr: captured.stderr,
                    exit_code: status.code(),
                    success: status.success(),
                })
            }
        }
    }

    /// Run a Git command in `dir` and fail closed with redacted stderr on non-zero exit.
    pub(crate) async fn run_checked(
        &self,
        dir: &Path,
        subcommand: &str,
        args: &[OsString],
        extra_env: &[(String, String)],
        stdin_bytes: Option<&[u8]>,
        max_output_bytes: Option<usize>,
    ) -> Result<GitOutput, WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                subcommand,
                args,
                extra_env,
                stdin_bytes,
                max_output_bytes,
            )
            .await?;
        ensure_success(subcommand, output)
    }

    /// Fail closed if the repository's local or worktree Git configuration defines executable
    /// `filter.*`, `merge.*.driver`, `hook.*.command`, or LFS programs, or overrides
    /// `core.worktree` to redirect Git operations outside the repository directory.
    pub(crate) async fn ensure_no_unsafe_repo_config(
        &self,
        dir: &Path,
    ) -> Result<(), WorktreeError> {
        self.ensure_no_unsafe_repo_config_with_env(dir, &[]).await
    }

    /// Variant of [`Self::ensure_no_unsafe_repo_config`] accepting explicit environment overrides
    /// (such as `GIT_CEILING_DIRECTORIES`) so the config check inspects the exact same repository
    /// discovery scope as a subsequent Git command.
    pub(crate) async fn ensure_no_unsafe_repo_config_with_env(
        &self,
        dir: &Path,
        extra_env: &[(String, String)],
    ) -> Result<(), WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                "config",
                &os_args(&[
                    "config",
                    "--includes",
                    "--show-scope",
                    "--null",
                    "--name-only",
                    "--get-regexp",
                    UNSAFE_GIT_CONFIG_REGEX,
                ]),
                extra_env,
                None,
                None,
            )
            .await?;
        check_unsafe_config_output(dir, &output)
    }

    /// Fail closed if an explicit `--git-dir` (such as a snapshot sandbox's `baseline.git`) is a
    /// symlink, is not a directory, or defines unsafe `filter.*`, `merge.*.driver`, or
    /// `core.worktree` settings.
    pub(crate) async fn ensure_no_unsafe_git_dir_config(
        &self,
        git_dir: &Path,
    ) -> Result<(), WorktreeError> {
        let meta = fs::symlink_metadata(git_dir).map_err(|source| WorktreeError::Io {
            operation: "stat external git_dir",
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(WorktreeError::SymlinkRejected {
                path: git_dir.to_path_buf(),
                reason: "external git_dir must not be a symlink".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(WorktreeError::UnsafeGitConfig {
                path: git_dir.to_path_buf(),
                reason: "external git_dir is not a directory".to_owned(),
            });
        }
        let output = self
            .run_with_git_dir(
                git_dir,
                None,
                "config",
                &os_args(&[
                    "config",
                    "--includes",
                    "--show-scope",
                    "--null",
                    "--name-only",
                    "--get-regexp",
                    UNSAFE_GIT_CONFIG_REGEX,
                ]),
                GitRunOptions::default(),
            )
            .await?;
        check_unsafe_config_output(git_dir, &output)
    }

    /// Inspect `dir` to determine whether it belongs to a non-bare Git repository.
    pub(crate) async fn discover_repo(&self, dir: &Path) -> Result<RepoInfo, WorktreeError> {
        let bare_check = self
            .run_in_dir(
                dir,
                "rev-parse",
                &os_args(&["rev-parse", "--is-bare-repository"]),
                &[],
                None,
                None,
            )
            .await?;
        if !bare_check.success {
            return Err(WorktreeError::NotAGitRepository {
                path: dir.to_path_buf(),
            });
        }
        let is_bare = String::from_utf8_lossy(&bare_check.stdout)
            .trim()
            .eq_ignore_ascii_case("true");
        if is_bare {
            return Err(WorktreeError::BareRepository {
                path: dir.to_path_buf(),
            });
        }

        // Inspect repository config from `dir` BEFORE resolving `--show-toplevel`, because a
        // hostile `core.worktree` override would otherwise point `--show-toplevel` outside `dir`.
        self.ensure_no_unsafe_repo_config(dir).await?;

        let toplevel = self
            .run_checked(
                dir,
                "rev-parse",
                &os_args(&["rev-parse", "--show-toplevel"]),
                &[],
                None,
                None,
            )
            .await?;
        let raw_root = String::from_utf8_lossy(&toplevel.stdout).trim().to_owned();
        if raw_root.is_empty() {
            return Err(WorktreeError::NotAGitRepository {
                path: dir.to_path_buf(),
            });
        }
        let repo_root =
            canonicalize(Path::new(&raw_root)).unwrap_or_else(|_| PathBuf::from(&raw_root));
        let canonical_dir = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !canonical_dir.starts_with(&repo_root) {
            return Err(WorktreeError::UnsafeGitConfig {
                path: dir.to_path_buf(),
                reason: format!(
                    "resolved repository root `{}` does not contain `{}`",
                    repo_root.display(),
                    canonical_dir.display()
                ),
            });
        }

        if repo_root != canonical_dir {
            self.ensure_no_unsafe_repo_config(&repo_root).await?;
        }

        let common_out = self
            .run_checked(
                &repo_root,
                "rev-parse",
                &os_args(&["rev-parse", "--git-common-dir"]),
                &[],
                None,
                None,
            )
            .await?;
        let raw_common = String::from_utf8_lossy(&common_out.stdout)
            .trim()
            .to_owned();
        let common_path = if Path::new(&raw_common).is_absolute() {
            PathBuf::from(&raw_common)
        } else {
            repo_root.join(&raw_common)
        };
        let common_dir = canonicalize(&common_path).unwrap_or(common_path);

        let primary_root = common_dir
            .file_name()
            .is_some_and(|name| name == ".git")
            .then(|| common_dir.parent().map(Path::to_path_buf))
            .flatten()
            .unwrap_or_else(|| repo_root.clone());

        let head_commit = self.resolve_head(&repo_root).await?;

        Ok(RepoInfo {
            repo_root,
            primary_root,
            common_dir,
            head_commit,
        })
    }

    /// Resolve `HEAD` to a [`CommitSha`], returning `Ok(None)` when the repository is unborn.
    pub(crate) async fn resolve_head(
        &self,
        dir: &Path,
    ) -> Result<Option<CommitSha>, WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                "rev-parse",
                &os_args(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]),
                &[],
                None,
                None,
            )
            .await?;
        if !output.success {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if raw.is_empty() {
            return Ok(None);
        }
        CommitSha::parse(raw).map(Some)
    }

    /// Resolve an arbitrary validated commit-ish (`ref_name`) to a [`CommitSha`].
    pub(crate) async fn resolve_commit(
        &self,
        dir: &Path,
        ref_name: &str,
    ) -> Result<CommitSha, WorktreeError> {
        let target = format!("{ref_name}^{{commit}}");
        let output = self
            .run_checked(
                dir,
                "rev-parse",
                &os_args(&["rev-parse", "--verify", &target]),
                &[],
                None,
                None,
            )
            .await?;
        CommitSha::parse(String::from_utf8_lossy(&output.stdout).trim())
    }

    /// Resolve a Git ref (e.g. `refs/heads/feat`) to a [`CommitSha`] if it exists.
    pub(crate) async fn resolve_ref_optional(
        &self,
        dir: &Path,
        full_ref: &str,
    ) -> Result<Option<CommitSha>, WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                "rev-parse",
                &os_args(&["rev-parse", "--verify", "--quiet", full_ref]),
                &[],
                None,
                None,
            )
            .await?;
        if !output.success {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if raw.is_empty() {
            return Ok(None);
        }
        CommitSha::parse(raw).map(Some)
    }

    /// Resolve the current checked-out local branch name (`None` when detached or unborn).
    pub(crate) async fn current_branch(
        &self,
        dir: &Path,
    ) -> Result<Option<BranchName>, WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                "symbolic-ref",
                &os_args(&["symbolic-ref", "--quiet", "--short", "HEAD"]),
                &[],
                None,
                None,
            )
            .await?;
        if !output.success {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if raw.is_empty() {
            return Ok(None);
        }
        BranchName::parse(raw).map(Some)
    }

    /// Check whether `refs/heads/<branch>` already exists in `dir`.
    pub(crate) async fn branch_exists(
        &self,
        dir: &Path,
        branch: &BranchName,
    ) -> Result<bool, WorktreeError> {
        let output = self
            .run_in_dir(
                dir,
                "show-ref",
                &os_args(&["show-ref", "--verify", "--quiet", &branch.full_ref()]),
                &[],
                None,
                None,
            )
            .await?;
        Ok(output.success)
    }

    /// Whether a branch, tag, or other ref contains `commit`, so that it outlives a detached `HEAD`.
    pub(crate) async fn is_reachable_from_a_ref(
        &self,
        dir: &Path,
        commit: &CommitSha,
    ) -> Result<bool, WorktreeError> {
        let output = self
            .run_checked(
                dir,
                "for-each-ref",
                &os_args(&["for-each-ref", "--count=1", "--contains", commit.as_str()]),
                &[],
                None,
                None,
            )
            .await?;
        Ok(!output.stdout.is_empty())
    }

    /// List registered worktrees from `git worktree list --porcelain`.
    pub(crate) async fn list_worktrees(
        &self,
        repo_dir: &Path,
    ) -> Result<Vec<PorcelainWorktree>, WorktreeError> {
        let output = self
            .run_checked(
                repo_dir,
                "worktree list",
                &os_args(&["worktree", "list", "--porcelain"]),
                &[],
                None,
                None,
            )
            .await?;
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_worktree_porcelain(&text))
    }

    /// List paths relative to `dir` that are tracked in the Git index yet match `.gitignore` /
    /// standard exclude rules, so `ReflinkCopy` baseline snapshots can preserve them.
    pub(crate) async fn tracked_ignored_files(
        &self,
        dir: &Path,
    ) -> Result<Vec<String>, WorktreeError> {
        let output = self
            .run_checked(
                dir,
                "ls-files",
                &os_args(&[
                    "ls-files",
                    "--cached",
                    "--ignored",
                    "--exclude-standard",
                    "-z",
                ]),
                &[],
                None,
                None,
            )
            .await?;
        let mut paths = Vec::new();
        for entry in output.stdout.split(|byte| *byte == 0) {
            if entry.is_empty() {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(entry) {
                paths.push(text.to_owned());
            }
        }
        Ok(paths)
    }

    /// Read porcelain status (`--porcelain=v1 -z --untracked-files=all`) for `dir`.
    pub(crate) async fn status_porcelain(
        &self,
        dir: &Path,
    ) -> Result<PorcelainStatus, WorktreeError> {
        self.ensure_no_unsafe_repo_config(dir).await?;
        let output = self
            .run_checked(
                dir,
                "status",
                &os_args(&[
                    "status",
                    "--porcelain=v1",
                    "-z",
                    "--untracked-files=all",
                    "--ignore-submodules=all",
                ]),
                &[("GIT_OPTIONAL_LOCKS".to_owned(), "0".to_owned())],
                None,
                None,
            )
            .await?;
        Ok(parse_porcelain_status(&output.stdout))
    }

    fn base_env(&self) -> Vec<(String, String)> {
        let mut pairs = vec![
            ("PATH".to_owned(), self.search_path.clone()),
            ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
            ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
            ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
            ("GIT_NO_LAZY_FETCH".to_owned(), "1".to_owned()),
            ("GIT_ALLOW_PROTOCOL".to_owned(), "none".to_owned()),
        ];
        for var in [
            "HOME",
            "USERPROFILE",
            // Git for Windows looks for the global config here before `USERPROFILE`.
            "HOMEDRIVE",
            "HOMEPATH",
            "XDG_CONFIG_HOME",
            "TMPDIR",
            "TEMP",
            "TMP",
        ] {
            if let Ok(val) = env::var(var) {
                pairs.push((var.to_owned(), val));
            }
        }
        pairs
    }
}

/// Config arguments for commands on the private store of a snapshot sandbox.
fn private_store_args() -> impl Iterator<Item = OsString> {
    SAFE_GIT_CONFIG_ARGS
        .into_iter()
        .chain(PRIVATE_STORE_CONFIG_ARGS)
        .map(OsString::from)
}

/// Environment that hides the user's config from commands on a private store.
fn private_store_env() -> Vec<(String, String)> {
    let no_file = if cfg!(windows) { "NUL" } else { "/dev/null" };
    vec![
        ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
        ("GIT_CONFIG_GLOBAL".to_owned(), no_file.to_owned()),
    ]
}

pub(crate) fn os_args(slice: &[&str]) -> Vec<OsString> {
    slice.iter().map(OsString::from).collect()
}

pub(crate) fn ensure_success(
    subcommand: &str,
    output: GitOutput,
) -> Result<GitOutput, WorktreeError> {
    if output.success {
        Ok(output)
    } else {
        let stderr = redact_sensitive_text(String::from_utf8_lossy(&output.stderr).trim());
        Err(WorktreeError::GitCommandFailed {
            subcommand: subcommand.to_owned(),
            exit_code: output.exit_code,
            stderr,
        })
    }
}

fn check_unsafe_config_output(dir: &Path, output: &GitOutput) -> Result<(), WorktreeError> {
    match output.exit_code {
        Some(1) => Ok(()),
        Some(0) => {
            let raw = output.stdout.strip_suffix(&[0]).unwrap_or(&output.stdout);
            let mut fields = raw.split(|byte| *byte == 0);
            while let Some(scope) = fields.next() {
                if scope.is_empty() {
                    break;
                }
                let key_bytes = fields.next().unwrap_or(b"<unknown>");
                if !matches!(scope, b"global" | b"system" | b"command") {
                    let scope_str = String::from_utf8_lossy(scope);
                    let key_str = String::from_utf8_lossy(key_bytes);
                    return Err(WorktreeError::UnsafeGitConfig {
                        path: dir.to_path_buf(),
                        reason: format!(
                            "repository defines `{key_str}` in `{scope_str}` config scope; \
                             repo-defined filters, merge drivers, hooks, LFS programs, and core.worktree overrides are blocked"
                        ),
                    });
                }
            }
            Ok(())
        }
        _ => {
            let stderr = redact_sensitive_text(String::from_utf8_lossy(&output.stderr).trim());
            Err(WorktreeError::UnsafeGitConfig {
                path: dir.to_path_buf(),
                reason: if stderr.is_empty() {
                    "failed to inspect repository git config for unsafe settings".to_owned()
                } else {
                    format!("failed to inspect repository git config: {stderr}")
                },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Command};

    use super::*;

    #[tokio::test]
    async fn user_ignore_file_applies_to_repositories_but_not_to_private_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&repo_dir).unwrap();
        fs::write(
            home_dir.join(".gitconfig"),
            "[core]\n\texcludesFile = ~/ignored-names\n",
        )
        .unwrap();
        fs::write(home_dir.join("ignored-names"), "*.txt\n").unwrap();
        let init_status = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["init", "--quiet"])
            .status()
            .unwrap();
        assert!(init_status.success());
        fs::write(repo_dir.join("notes.txt"), "ignored by the user\n").unwrap();
        fs::write(repo_dir.join("README.md"), "# demo\n").unwrap();

        let runner =
            GitRunner::discover(None, &[], DEFAULT_GIT_TIMEOUT, DEFAULT_MAX_GIT_OUTPUT_BYTES)
                .unwrap();
        let home = home_dir.to_string_lossy().into_owned();
        let user_env = vec![
            ("HOME".to_owned(), home.clone()),
            ("USERPROFILE".to_owned(), home.clone()),
            ("XDG_CONFIG_HOME".to_owned(), home),
        ];
        let status_args = os_args(&["status", "--porcelain=v1", "--untracked-files=all"]);

        let in_repo = runner
            .run_checked(&repo_dir, "status", &status_args, &user_env, None, None)
            .await
            .unwrap();
        assert_eq!(in_repo.stdout, b"?? README.md\n");

        let in_store = runner
            .run_with_git_dir(
                &repo_dir.join(".git"),
                Some(&repo_dir),
                "status",
                &status_args,
                GitRunOptions {
                    extra_env: &user_env,
                    ..GitRunOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(in_store.stdout, b"?? README.md\n?? notes.txt\n");
    }
}
