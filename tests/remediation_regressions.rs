//! Security and correctness regression tests for `oms-worktree` covering symlink-mode bypasses,
//! patch hunk smuggling, `-p1` prefix mismatches, intra-workspace symlink isolation, hostile Git
//! filters/textconv/merge drivers, tracked-but-gitignored preservation, non-ASCII UTF-8 paths,
//! concurrency slot safety, provenance protection, and dirty snapshot removal (`CS-50`, `CS-53`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test helpers"
)]

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use oms_contracts::{ContentDigest, RelativeResourcePath, SessionId};
use oms_platform_user::canonicalize;
use oms_sdk::FixedClock;
use oms_worktree::{
    AddWorktreeRequest, ApplyPatchOptions, BranchName, CaptureBranchOptions, CapturePatchOptions,
    CapturedBranchOutcome, CapturedPatch, CopyLimits, IsolatedRunRequest, IsolationRunId,
    MaterializedStrategy, PatchApplyStatus, RemoveWorktreeRequest, SessionSwitchRequest,
    SessionWorktreeTracker, WorktreeCheckoutMode, WorktreeConfig, WorktreeError, WorktreeId,
    WorktreeManager, WorktreeSlug, WorktreeStrategy,
};
use tempfile::TempDir;

fn run_test_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.excludesFile=", "-c", "core.attributesFile="])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn test git");
    assert!(
        output.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn create_test_git_repo() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("create temp dir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(repo_dir.join("src")).expect("create src dir");
    run_test_git(&repo_dir, &["init", "--quiet"]);
    run_test_git(&repo_dir, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    run_test_git(&repo_dir, &["config", "user.name", "Test Author"]);
    run_test_git(&repo_dir, &["config", "user.email", "test@example.com"]);
    run_test_git(&repo_dir, &["config", "commit.gpgSign", "false"]);
    run_test_git(&repo_dir, &["config", "core.autocrlf", "false"]);

    fs::write(repo_dir.join("README.md"), "# Demo\nhello\n").expect("write README");
    fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");

    run_test_git(&repo_dir, &["add", "."]);
    run_test_git(&repo_dir, &["commit", "--quiet", "-m", "initial commit"]);
    let canonical = canonicalize(&repo_dir).expect("canonicalize repo");
    (tmp, canonical)
}

fn build_manager(root: &Path) -> WorktreeManager {
    let clock = Arc::new(FixedClock::new(1_798_160_523_000));
    WorktreeManager::with_clock(WorktreeConfig::new(root), clock).expect("construct manager")
}

fn make_untrusted_patch(text: &str) -> CapturedPatch {
    CapturedPatch {
        run_id: IsolationRunId::parse("untrusted-agent").unwrap(),
        digest: ContentDigest::sha256_of(text.as_bytes()),
        byte_len: text.len(),
        is_empty: false,
        touched_files: Vec::new(),
        base_commit: None,
        artifact_path: None,
        patch_text: text.to_owned(),
    }
}

#[tokio::test]
async fn patch_validation_blocks_symlink_mode_bypasses_smuggling_and_prefix_mismatch() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Octal symlink mode variants and trailing whitespace are rejected fail-closed.
    for mode_line in [
        "new file mode 120777",
        "new file mode 0120000",
        "new file mode 120644",
        "new file mode 120000 ",
        "new file mode  120000",
        "new file mode +120000",
        "new file mode 10120000",
    ] {
        let patch = make_untrusted_patch(&format!(
            "diff --git a/evil b/evil\n{mode_line}\n--- /dev/null\n+++ b/evil\n@@ -0,0 +1 @@\n+/etc/passwd\n"
        ));
        assert!(
            matches!(
                manager
                    .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
                    .await,
                Err(WorktreeError::InvalidPatch { .. })
            ),
            "mode bypass unexpectedly allowed: {mode_line:?}"
        );
        assert!(!repo_dir.join("evil").exists());
    }

    // Smuggled plain unified diff after a normal hunk is parsed and validated.
    let smuggled_evil = make_untrusted_patch(
        "diff --git a/README.md b/README.md\n\
         --- a/README.md\n\
         +++ b/README.md\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +world\n\
         --- /dev/null\n\
         +++ b/GIT~1/config\n\
         @@ -0,0 +1 @@\n\
         +pwned\n",
    );
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &smuggled_evil, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    // Headerless traditional section appended after a `diff --git` hunk is rejected fail-closed.
    let headerless_second = make_untrusted_patch(
        "diff --git a/README.md b/README.md\n\
         --- a/README.md\n\
         +++ b/README.md\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +world\n\
         --- /dev/null\n\
         +++ b/SMUGGLED.txt\n\
         @@ -0,0 +1 @@\n\
         +tracked\n",
    );
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &headerless_second, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    // A properly framed multi-file `diff --git` patch succeeds and reports every touched path.
    let multi_git = make_untrusted_patch(
        "diff --git a/README.md b/README.md\n\
         --- a/README.md\n\
         +++ b/README.md\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +world\n\
         diff --git a/ADDED.txt b/ADDED.txt\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/ADDED.txt\n\
         @@ -0,0 +1 @@\n\
         +tracked\n",
    );
    let report = manager
        .apply_captured_patch(
            &repo_dir,
            &multi_git,
            ApplyPatchOptions {
                dry_run: true,
                ..ApplyPatchOptions::default()
            },
        )
        .await
        .expect("benign multi-file git diff dry-run succeeds");
    let touched: Vec<&str> = report
        .touched_files
        .iter()
        .map(RelativeResourcePath::as_str)
        .collect();
    assert_eq!(touched, vec!["ADDED.txt", "README.md"]);

    // Non-canonical `-p1` prefix like `+++ x/secret.txt` is rejected fail-closed.
    let mismatch_prefix =
        make_untrusted_patch("--- /dev/null\n+++ x/secret.txt\n@@ -0,0 +1 @@\n+oops\n");
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &mismatch_prefix, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));
    assert!(!repo_dir.join("secret.txt").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn isolated_subagent_symlink_retargeting_is_rejected_on_capture_and_apply() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    std::os::unix::fs::symlink("README.md", repo_dir.join("doc-link")).unwrap();
    run_test_git(&repo_dir, &["add", "doc-link"]);
    run_test_git(&repo_dir, &["commit", "--quiet", "-m", "add safe symlink"]);

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("symlink-retarget").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();

    // Retarget the existing symlink inside the isolated worktree.
    fs::remove_file(iso.workspace_path.join("doc-link")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", iso.workspace_path.join("doc-link")).unwrap();

    // `capture_patch` rejects the retargeted symlink (`index <old>..<new> 120000`).
    assert!(matches!(
        manager
            .capture_patch(&iso, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    // Even if a caller feeds the real `git diff` directly into `apply_captured_patch`, it is
    // rejected when `allow_symlink_patches` is false.
    let raw_diff = run_test_git(&iso.workspace_path, &["diff"]);
    assert!(
        raw_diff.contains("120000"),
        "expected symlink index mode in diff: {raw_diff}"
    );
    let crafted = make_untrusted_patch(&raw_diff);
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &crafted, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));
    assert_eq!(
        fs::read_link(repo_dir.join("doc-link")).unwrap(),
        PathBuf::from("README.md")
    );

    manager.cleanup_isolated_run(&iso).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn snapshot_copy_rejects_absolute_intra_workspace_and_excluded_target_symlinks() {
    use oms_worktree::{CopyLimits, SymlinkCopyPolicy};

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Case 1: absolute symlink pointing inside `source_dir` must be rejected.
    {
        let src_tmp = TempDir::new().unwrap();
        let src = canonicalize(src_tmp.path()).unwrap().join("workspace");
        fs::create_dir_all(&src).unwrap();
        let cfg = src.join("config.toml");
        fs::write(&cfg, "host = true\n").unwrap();
        std::os::unix::fs::symlink(&cfg, src.join("abs-link")).unwrap();

        let req = AddWorktreeRequest::for_snapshot(&src, WorktreeSlug::parse("abs-sym").unwrap());
        assert!(matches!(
            manager.add(req).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
    }

    // Case 2: relative symlink targeting excluded `.env` must be rejected.
    {
        let src_tmp = TempDir::new().unwrap();
        let src = src_tmp.path().join("workspace");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join(".env"), "SECRET=do-not-leak\n").unwrap();
        std::os::unix::fs::symlink(".env", src.join("env-alias")).unwrap();

        let req = AddWorktreeRequest::for_snapshot(&src, WorktreeSlug::parse("env-sym").unwrap());
        assert!(matches!(
            manager.add(req).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
    }

    // Case 3: relative symlink targeting excluded `.git/config` must be rejected.
    {
        let src_tmp = TempDir::new().unwrap();
        let src = src_tmp.path().join("workspace");
        fs::create_dir_all(src.join(".git")).unwrap();
        fs::write(src.join(".git/config"), "[core]\n").unwrap();
        std::os::unix::fs::symlink(".git/config", src.join("git-alias")).unwrap();

        let req = AddWorktreeRequest::for_snapshot(&src, WorktreeSlug::parse("git-sym").unwrap());
        assert!(matches!(
            manager.add(req).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
    }

    // Case 4: relative symlink that traverses above root and back into source basename must be rejected.
    {
        let src_tmp = TempDir::new().unwrap();
        let src = src_tmp.path().join("project");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ok.txt"), "safe\n").unwrap();
        std::os::unix::fs::symlink("../project/ok.txt", src.join("bounce")).unwrap();

        let req = AddWorktreeRequest::for_snapshot(&src, WorktreeSlug::parse("bounce").unwrap());
        assert!(matches!(
            manager.add(req).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
    }

    // Positive control: relative intra-workspace symlink to non-excluded file is recreated inside
    // the sandbox and writes through it never touch the host file.
    {
        let src_tmp = TempDir::new().unwrap();
        let src = src_tmp.path().join("project");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("config.toml"), "host = true\n").unwrap();
        std::os::unix::fs::symlink("../config.toml", src.join("sub/rel-link")).unwrap();

        let mut req =
            AddWorktreeRequest::for_snapshot(&src, WorktreeSlug::parse("rel-ok").unwrap());
        req.copy_limits = Some(CopyLimits {
            symlink_policy: SymlinkCopyPolicy::RecreateIntraWorkspace,
            ..CopyLimits::default()
        });
        let created = manager
            .add(req)
            .await
            .expect("relative intra-workspace symlink succeeds");
        fs::write(created.path.join("sub/rel-link"), "sandbox = true\n").unwrap();
        assert_eq!(
            fs::read_to_string(src.join("config.toml")).unwrap(),
            "host = true\n"
        );
        assert_eq!(
            fs::read_to_string(created.path.join("config.toml")).unwrap(),
            "sandbox = true\n"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn hostile_repo_filters_merge_drivers_and_textconv_cannot_execute() {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // 1. Repo-defined `filter.*.smudge` / `filter.*.clean` must fail closed without executing.
    {
        let (_tmp, repo_dir) = create_test_git_repo();
        let marker = repo_dir.join(".git/filter_pwned");
        fs::write(repo_dir.join(".gitattributes"), "*.md filter=evil\n").unwrap();
        run_test_git(&repo_dir, &["add", ".gitattributes"]);
        run_test_git(&repo_dir, &["commit", "--quiet", "-m", "add attributes"]);
        run_test_git(
            &repo_dir,
            &[
                "config",
                "filter.evil.smudge",
                &format!("touch '{}'; cat", marker.display()),
            ],
        );
        run_test_git(
            &repo_dir,
            &[
                "config",
                "filter.evil.clean",
                &format!("touch '{}'; cat", marker.display()),
            ],
        );

        assert!(matches!(
            manager
                .add(AddWorktreeRequest::for_branch(
                    &repo_dir,
                    BranchName::parse("feat/filter-blocked").unwrap(),
                ))
                .await,
            Err(WorktreeError::UnsafeGitConfig { .. })
        ));
        assert!(matches!(
            manager.status(&repo_dir, None, None).await,
            Err(WorktreeError::UnsafeGitConfig { .. })
        ));
        assert!(
            !marker.exists(),
            "hostile filter.evil smudge/clean must never execute"
        );
    }

    // 2. Repo-defined `merge.*.driver` must fail closed without executing.
    {
        let (_tmp, repo_dir) = create_test_git_repo();
        let marker = repo_dir.join(".git/merge_pwned");
        run_test_git(
            &repo_dir,
            &[
                "config",
                "merge.evil.driver",
                &format!("touch '{}'; exit 1", marker.display()),
            ],
        );
        assert!(matches!(
            manager
                .prepare_isolated_run(IsolatedRunRequest::new(
                    IsolationRunId::parse("merge-blocked").unwrap(),
                    &repo_dir,
                ))
                .await,
            Err(WorktreeError::UnsafeGitConfig { .. })
        ));
        assert!(!marker.exists(), "hostile merge driver must never execute");
    }

    // 3. Repo-defined `diff.*.textconv` must NOT execute and must NOT corrupt captured patches.
    {
        let (_tmp, repo_dir) = create_test_git_repo();
        let marker = repo_dir.join(".git/textconv_ran");
        fs::write(repo_dir.join(".gitattributes"), "*.md diff=tx\n").unwrap();
        run_test_git(&repo_dir, &["add", ".gitattributes"]);
        run_test_git(&repo_dir, &["commit", "--quiet", "-m", "add textconv attr"]);
        run_test_git(
            &repo_dir,
            &[
                "config",
                "diff.tx.textconv",
                &format!("touch '{}'; echo CORRUPTED", marker.display()),
            ],
        );

        let iso = manager
            .prepare_isolated_run(IsolatedRunRequest::new(
                IsolationRunId::parse("textconv-safe").unwrap(),
                &repo_dir,
            ))
            .await
            .expect("benign repo with textconv still works");
        fs::write(iso.workspace_path.join("README.md"), "# Demo\nupdated\n").unwrap();

        let captured = manager
            .capture_patch(&iso, CapturePatchOptions::default())
            .await
            .expect("capture patch without running textconv");
        assert!(!marker.exists(), "diff.tx.textconv must never execute");
        assert!(!captured.patch_text.contains("CORRUPTED"));

        let applied = manager
            .apply_captured_patch(&repo_dir, &captured, ApplyPatchOptions::default())
            .await
            .expect("uncorrupted patch applies cleanly");
        assert_eq!(applied.status, PatchApplyStatus::Applied);
        assert!(
            fs::read_to_string(repo_dir.join("README.md"))
                .unwrap()
                .contains("updated")
        );

        manager.cleanup_isolated_run(&iso).await.unwrap();
    }
}

#[tokio::test]
async fn tracked_gitignored_files_and_non_ascii_utf8_paths_survive_capture_and_status() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    fs::write(repo_dir.join(".gitignore"), "*.ignored\n").unwrap();
    fs::write(repo_dir.join("pinned.ignored"), "must survive\n").unwrap();
    fs::write(repo_dir.join("café.txt"), "initial café\n").unwrap();
    run_test_git(&repo_dir, &["add", ".gitignore", "café.txt"]);
    run_test_git(&repo_dir, &["add", "-f", "pinned.ignored"]);
    run_test_git(
        &repo_dir,
        &["commit", "--quiet", "-m", "add ignored and utf8"],
    );

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("utf8-and-ignored").unwrap(),
            &repo_dir,
        ))
        .await
        .expect("prepare isolated run");

    // Modify existing non-ASCII UTF-8 file and add a new one without touching `pinned.ignored`.
    fs::write(iso.workspace_path.join("café.txt"), "updated café\n").unwrap();
    fs::write(iso.workspace_path.join("naïve.txt"), "bonjour\n").unwrap();

    let patch = manager
        .capture_patch(&iso, CapturePatchOptions::default())
        .await
        .expect("capture non-ASCII patch");
    let touched: Vec<&str> = patch
        .touched_files
        .iter()
        .map(RelativeResourcePath::as_str)
        .collect();
    assert_eq!(
        touched,
        vec!["café.txt", "naïve.txt"],
        "tracked-but-gitignored file must NOT produce a phantom deletion"
    );

    let applied = manager
        .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
        .await
        .expect("apply non-ASCII patch cleanly");
    assert_eq!(applied.status, PatchApplyStatus::Applied);
    assert_eq!(
        fs::read_to_string(repo_dir.join("pinned.ignored")).unwrap(),
        "must survive\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("café.txt")).unwrap(),
        "updated café\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("naïve.txt")).unwrap(),
        "bonjour\n"
    );

    // SnapshotWorkspace status must also report raw UTF-8 filenames without octal quoting.
    let sandbox = manager
        .add(AddWorktreeRequest::for_snapshot(
            &repo_dir,
            WorktreeSlug::parse("utf8-snap").unwrap(),
        ))
        .await
        .expect("create snapshot sandbox");
    fs::write(sandbox.path.join("café.txt"), "sandbox café\n").unwrap();
    let snap_status = manager
        .status(&sandbox.path, None, None)
        .await
        .expect("snapshot status");
    assert!(snap_status.dirty);
    assert_eq!(snap_status.changed_files, vec!["café.txt".to_owned()]);

    manager.cleanup_isolated_run(&iso).await.unwrap();
}

#[tokio::test]
async fn concurrent_reflink_allocations_produce_distinct_directories_without_collision() {
    let src_tmp = TempDir::new().unwrap();
    let src_dir = src_tmp.path().join("workspace");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("hello.txt"), "hello\n").unwrap();

    let wt_tmp = TempDir::new().unwrap();
    let manager = Arc::new(build_manager(wt_tmp.path()));

    let mut handles = Vec::new();
    for _ in 0..8usize {
        let mgr = Arc::clone(&manager);
        let src = src_dir.clone();
        handles.push(tokio::spawn(async move {
            mgr.add(AddWorktreeRequest::for_snapshot(
                src,
                WorktreeSlug::parse("concurrent-snap").unwrap(),
            ))
            .await
        }));
    }

    let mut ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for handle in handles {
        let created = handle.await.unwrap().expect("concurrent snapshot add");
        assert!(ids.insert(created.id.clone()), "duplicate worktree id");
        assert!(paths.insert(created.path.clone()), "duplicate path");
        assert!(created.path.join("hello.txt").is_file());
    }
    assert_eq!(ids.len(), 8);

    // Also verify concurrent `prepare_isolated_run` with `ReflinkCopy` and identical run_id.
    let mut iso_handles = Vec::new();
    for _ in 0..8usize {
        let mgr = Arc::clone(&manager);
        let src = src_dir.clone();
        iso_handles.push(tokio::spawn(async move {
            let mut req =
                IsolatedRunRequest::new(IsolationRunId::parse("same-run-id").unwrap(), src);
            req.strategy = WorktreeStrategy::ReflinkCopy;
            mgr.prepare_isolated_run(req).await
        }));
    }

    let mut iso_ids = BTreeSet::new();
    let mut iso_paths = BTreeSet::new();
    for handle in iso_handles {
        let iso = handle
            .await
            .unwrap()
            .expect("concurrent reflink isolated run");
        assert!(
            iso_ids.insert(iso.worktree_id.clone()),
            "duplicate isolated worktree id"
        );
        assert!(
            iso_paths.insert(iso.workspace_path.clone()),
            "duplicate isolated workspace path"
        );
        assert!(iso.workspace_path.join("hello.txt").is_file());
    }
    assert_eq!(iso_ids.len(), 8);
}

#[tokio::test]
async fn reflink_probe_handles_deeply_nested_and_empty_source_directories_safely() {
    // Deeply nested regular file (depth > 4) and completely empty source directory.
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let deep_tmp = TempDir::new().unwrap();
    let deep_src = deep_tmp.path().join("deep-src");
    let nested_dir = deep_src.join("a/b/c/d/e/f");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(nested_dir.join("leaf.txt"), "deep leaf\n").unwrap();

    let deep_created = manager
        .add(AddWorktreeRequest::for_snapshot(
            &deep_src,
            WorktreeSlug::parse("deep-snap").unwrap(),
        ))
        .await
        .expect("deeply nested snapshot succeeds");
    assert_eq!(
        fs::read_to_string(deep_created.path.join("a/b/c/d/e/f/leaf.txt")).unwrap(),
        "deep leaf\n"
    );

    let empty_tmp = TempDir::new().unwrap();
    let empty_src = empty_tmp.path().join("empty-src");
    fs::create_dir_all(&empty_src).unwrap();

    let empty_created = manager
        .add(AddWorktreeRequest::for_snapshot(
            &empty_src,
            WorktreeSlug::parse("empty-snap").unwrap(),
        ))
        .await
        .expect("empty source snapshot succeeds");
    assert!(empty_created.path.is_dir());
}

#[tokio::test]
async fn capture_branch_force_overwrite_refuses_checked_out_branch() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let head_before = run_test_git(&repo_dir, &["rev-parse", "HEAD"]);
    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("branch-guard").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();
    fs::write(iso.workspace_path.join("README.md"), "# Mutated\n").unwrap();

    let mut overwrite_main = CaptureBranchOptions::new(BranchName::parse("main").unwrap());
    overwrite_main.force_overwrite = true;
    assert!(matches!(
        manager.capture_branch(&iso, overwrite_main).await,
        Err(WorktreeError::InvalidInput {
            field: "branch_name",
            ..
        })
    ));
    assert_eq!(
        run_test_git(&repo_dir, &["rev-parse", "HEAD"]),
        head_before,
        "checked-out branch must remain unmodified"
    );

    // Positive control: force-overwriting a non-checked-out branch succeeds.
    let target_branch = BranchName::parse("oms/task/reusable").unwrap();
    run_test_git(&repo_dir, &["branch", target_branch.as_str()]);
    let mut overwrite_other = CaptureBranchOptions::new(target_branch.clone());
    overwrite_other.force_overwrite = true;
    let outcome = manager
        .capture_branch(&iso, overwrite_other)
        .await
        .expect("force overwrite of unattached branch succeeds");
    assert!(matches!(outcome, CapturedBranchOutcome::Committed(_)));

    manager.cleanup_isolated_run(&iso).await.unwrap();
}

#[tokio::test]
async fn tampered_dot_git_pointer_cannot_redirect_worktree_provenance() {
    let (_real_tmp, real_repo) = create_test_git_repo();
    let (_victim_tmp, victim_repo) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let created_wt = manager
        .add(AddWorktreeRequest::for_branch(
            &real_repo,
            BranchName::parse("feat/real").unwrap(),
        ))
        .await
        .unwrap();

    // Create a legitimate external worktree in `victim_repo` so we have a real victim gitdir.
    let victim_wt_tmp = TempDir::new().unwrap();
    let victim_wt_dir = victim_wt_tmp.path().join("victim-wt");
    run_test_git(
        &victim_repo,
        &[
            "worktree",
            "add",
            "-b",
            "victim-branch",
            victim_wt_dir.to_str().unwrap(),
        ],
    );
    let victim_pointer = fs::read_to_string(victim_wt_dir.join(".git")).unwrap();

    // Tamper with the managed worktree's `.git` file to point at `victim_repo`.
    fs::write(created_wt.path.join(".git"), &victim_pointer).unwrap();

    assert!(
        manager.list(Some(&victim_repo)).unwrap().is_empty(),
        "tampered `.git` pointer must not claim ownership by victim_repo"
    );
    let real_entries = manager.list(Some(&real_repo)).unwrap();
    assert_eq!(real_entries.len(), 1);
    assert_eq!(real_entries[0].id, created_wt.id);
    assert!(
        real_entries[0].is_orphaned(),
        "tampered `.git` pointer must be flagged as orphaned"
    );

    // Removing the tampered worktree must not delete `victim-branch` in `victim_repo`.
    manager
        .remove(RemoveWorktreeRequest {
            id: created_wt.id,
            force: true,
            delete_branch: true,
            force_delete_branch: true,
        })
        .await
        .unwrap();
    let victim_branches = run_test_git(&victim_repo, &["branch", "--list", "victim-branch"]);
    assert!(
        victim_branches.contains("victim-branch"),
        "victim_repo branch must not be touched"
    );
}

#[tokio::test]
async fn session_switch_reflink_clean_source_preserves_untracked_dotenv_and_dirty_snapshot_respects_force()
 {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Untracked `.env` secret in source repo must survive `switch_to_new_worktree` with
    // `ReflinkCopy` + `clean_source: true`.
    fs::write(repo_dir.join(".env"), "API_TOKEN=secret-do-not-wipe\n").unwrap();
    fs::write(repo_dir.join("README.md"), "# Dirty WIP\n").unwrap();

    let mut tracker = SessionWorktreeTracker::new(SessionId::new(11), &repo_dir).unwrap();
    let outcome = tracker
        .switch_to_new_worktree(
            &manager,
            SessionSwitchRequest {
                branch: Some(BranchName::parse("wt/reflink-preserve").unwrap()),
                strategy: WorktreeStrategy::ReflinkCopy,
                keep_changes: true,
                clean_source: true,
            },
        )
        .await
        .expect("reflink session switch");
    assert!(!outcome.source_cleaned);
    assert!(outcome.source_clean_warning.is_some());
    assert!(matches!(
        outcome.record.strategy,
        MaterializedStrategy::ReflinkCopy { .. }
    ));
    assert_eq!(
        fs::read_to_string(repo_dir.join(".env")).unwrap(),
        "API_TOKEN=secret-do-not-wipe\n"
    );
    assert!(!outcome.record.path.join(".env").exists());

    // `remove` with `force: false` must fail closed on a dirty `SnapshotSandbox`.
    let snap = manager
        .add(AddWorktreeRequest::for_snapshot(
            &repo_dir,
            WorktreeSlug::parse("dirty-guard").unwrap(),
        ))
        .await
        .unwrap();
    fs::write(snap.path.join("README.md"), "# Unsaved sandbox edit\n").unwrap();

    assert!(matches!(
        manager
            .remove(RemoveWorktreeRequest {
                id: snap.id.clone(),
                force: false,
                delete_branch: false,
                force_delete_branch: false,
            })
            .await,
        Err(WorktreeError::DirtyWorktree { .. })
    ));
    assert!(snap.path.is_dir(), "dirty snapshot must remain on disk");

    // Passing `force: true` removes the dirty snapshot cleanly.
    manager
        .remove(RemoveWorktreeRequest {
            id: snap.id,
            force: true,
            delete_branch: false,
            force_delete_branch: false,
        })
        .await
        .expect("force remove dirty snapshot succeeds");
    assert!(!snap.base_dir.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn existing_symlink_retargeting_without_mode_headers_is_rejected_in_git_and_nongit_targets() {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Target 1: Git repository with an existing intra-workspace file symlink and directory symlink.
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    std::os::unix::fs::symlink("README.md", repo_dir.join("doc-link")).unwrap();
    std::os::unix::fs::symlink("src", repo_dir.join("src-link")).unwrap();
    run_test_git(&repo_dir, &["add", "doc-link", "src-link"]);
    run_test_git(
        &repo_dir,
        &["commit", "--quiet", "-m", "add intra symlinks"],
    );

    // Target 2: Non-git directory with the same existing intra-workspace symlinks.
    let nongit_tmp = TempDir::new().unwrap();
    let nongit_dir = canonicalize(nongit_tmp.path()).unwrap().join("plain");
    fs::create_dir_all(nongit_dir.join("src")).unwrap();
    fs::write(nongit_dir.join("README.md"), "# Demo\nhello\n").unwrap();
    fs::write(nongit_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::os::unix::fs::symlink("README.md", nongit_dir.join("doc-link")).unwrap();
    std::os::unix::fs::symlink("src", nongit_dir.join("src-link")).unwrap();

    // Crafted patch omitting `index`/mode headers to attempt retargeting `doc-link` -> `/etc/passwd`.
    let mode_omitted_retarget = make_untrusted_patch(
        "diff --git a/doc-link b/doc-link\n\
         --- a/doc-link\n\
         +++ b/doc-link\n\
         @@ -1 +1 @@\n\
         -README.md\n\
         \\ No newline at end of file\n\
         +/etc/passwd\n\
         \\ No newline at end of file\n",
    );

    // Crafted patch writing through an existing intra-workspace symlink directory ancestor.
    let ancestor_symlink_patch = make_untrusted_patch(
        "diff --git a/src-link/lib.rs b/src-link/lib.rs\n\
         --- a/src-link/lib.rs\n\
         +++ b/src-link/lib.rs\n\
         @@ -1 +1 @@\n\
         -pub fn ok() {}\n\
         +pub fn hijacked() {}\n",
    );

    for target in [&repo_dir, &nongit_dir] {
        assert!(matches!(
            manager
                .check_captured_patch(target, &mode_omitted_retarget)
                .await,
            Err(WorktreeError::InvalidPatch { .. })
        ));
        assert!(matches!(
            manager
                .apply_captured_patch(target, &mode_omitted_retarget, ApplyPatchOptions::default())
                .await,
            Err(WorktreeError::InvalidPatch { .. })
        ));
        assert_eq!(
            fs::read_link(target.join("doc-link")).unwrap(),
            PathBuf::from("README.md"),
            "existing symlink must not be retargeted in {}",
            target.display()
        );

        assert!(matches!(
            manager
                .apply_captured_patch(
                    target,
                    &ancestor_symlink_patch,
                    ApplyPatchOptions::default()
                )
                .await,
            Err(WorktreeError::InvalidPatch { .. })
        ));
        assert_eq!(
            fs::read_to_string(target.join("src/lib.rs")).unwrap(),
            "pub fn ok() {}\n"
        );

        // Positive control: normal patch to a non-symlink file succeeds cleanly.
        let safe_patch = make_untrusted_patch(
            "diff --git a/README.md b/README.md\n\
             --- a/README.md\n\
             +++ b/README.md\n\
             @@ -1,2 +1,2 @@\n \
             # Demo\n\
             -hello\n\
             +updated\n",
        );
        let applied = manager
            .apply_captured_patch(target, &safe_patch, ApplyPatchOptions::default())
            .await
            .expect("normal regular-file patch succeeds");
        assert_eq!(applied.status, PatchApplyStatus::Applied);
    }
}

#[tokio::test]
async fn hostile_core_worktree_config_is_blocked_across_add_status_isolation_and_session_clean() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let victim_tmp = TempDir::new().unwrap();
    let victim_dir = canonicalize(victim_tmp.path()).unwrap().join("victim");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("precious.txt");
    fs::write(&victim_file, "must never be wiped or enumerated\n").unwrap();

    run_test_git(
        &repo_dir,
        &["config", "core.worktree", victim_dir.to_str().unwrap()],
    );

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // `status` must reject `core.worktree` fail-closed without enumerating `victim_dir`.
    assert!(matches!(
        manager.status(&repo_dir, None, None).await,
        Err(WorktreeError::UnsafeGitConfig { .. })
    ));

    // `add` must reject `core.worktree` under GitWorktree, Auto, and ReflinkCopy alike.
    for strategy in [
        WorktreeStrategy::GitWorktree,
        WorktreeStrategy::Auto,
        WorktreeStrategy::ReflinkCopy,
    ] {
        let mut req = AddWorktreeRequest::for_branch(
            &repo_dir,
            BranchName::parse("feat/worktree-escape").unwrap(),
        );
        req.strategy = strategy;
        assert!(
            matches!(
                manager.add(req).await,
                Err(WorktreeError::UnsafeGitConfig { .. })
            ),
            "add unexpectedly accepted core.worktree under {strategy:?}"
        );

        let mut iso_req =
            IsolatedRunRequest::new(IsolationRunId::parse("escape-run").unwrap(), &repo_dir);
        iso_req.strategy = strategy;
        assert!(
            matches!(
                manager.prepare_isolated_run(iso_req).await,
                Err(WorktreeError::UnsafeGitConfig { .. })
            ),
            "prepare_isolated_run unexpectedly accepted core.worktree under {strategy:?}"
        );
    }

    // Session `/wt` switch with `clean_source: true` must fail closed and leave victim intact.
    let mut tracker = SessionWorktreeTracker::new(SessionId::new(21), &repo_dir).unwrap();
    assert!(matches!(
        tracker
            .switch_to_new_worktree(
                &manager,
                SessionSwitchRequest {
                    branch: Some(BranchName::parse("wt/escape-clean").unwrap()),
                    strategy: WorktreeStrategy::GitWorktree,
                    keep_changes: true,
                    clean_source: true,
                },
            )
            .await,
        Err(WorktreeError::UnsafeGitConfig { .. })
    ));
    assert_eq!(
        fs::read_to_string(&victim_file).unwrap(),
        "must never be wiped or enumerated\n"
    );

    // Included config files defining `core.worktree` are also blocked. Use `git config -f` so
    // Windows backslashes in `victim_dir` are escaped properly and Git exercises the
    // `core.worktree` key match rather than failing with a config syntax error.
    let (_inc_repo_tmp, inc_repo) = create_test_git_repo();
    let inc_file = victim_tmp.path().join("extra.gitconfig");
    run_test_git(
        &inc_repo,
        &[
            "config",
            "-f",
            inc_file.to_str().unwrap(),
            "core.worktree",
            victim_dir.to_str().unwrap(),
        ],
    );
    run_test_git(
        &inc_repo,
        &["config", "include.path", inc_file.to_str().unwrap()],
    );
    let inc_err = manager
        .status(&inc_repo, None, None)
        .await
        .expect_err("included core.worktree must be blocked");
    assert!(
        matches!(
            &inc_err,
            WorktreeError::UnsafeGitConfig { reason, .. } if reason.contains("core.worktree")
        ),
        "expected UnsafeGitConfig matching core.worktree, got: {inc_err}"
    );
    assert_eq!(
        fs::read_to_string(&victim_file).unwrap(),
        "must never be wiped or enumerated\n"
    );
}

#[tokio::test]
async fn headerless_traditional_diffs_and_space_timestamp_differentials_are_rejected() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    #[cfg(unix)]
    let outside_tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    let outside_secret = outside_tmp.path().join("outside.txt");
    #[cfg(unix)]
    {
        fs::write(&outside_secret, "secret\n").unwrap();
        std::os::unix::fs::symlink(&outside_secret, repo_dir.join("ext-link")).unwrap();
    }

    let crafted_patches = [
        // Spoofed `touched_files` via traditional space-separated timestamp.
        "--- a/README.md 2026-01-01\n\
         +++ b/README.md 2026-01-01\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +spoofed\n",
        // HFS+ invisible-character `.git` alias bypass via traditional timestamp.
        "--- /dev/null\n\
         +++ b/.g\u{200d}it 2026-01-01\n\
         @@ -0,0 +1 @@\n\
         +evil\n",
        // Windows reserved device name bypass via traditional timestamp.
        "--- /dev/null\n\
         +++ b/NUL 2026-01-01\n\
         @@ -0,0 +1 @@\n\
         +evil\n",
        // Traditional section appended after a valid `diff --git` hunk attempting symlink deletion.
        "diff --git a/README.md b/README.md\n\
         --- a/README.md\n\
         +++ b/README.md\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +world\n\
         --- a/ext-link 2026-01-01\n\
         +++ /dev/null\n\
         @@ -1 +0,0 @@\n\
         -secret\n",
        // Blank line between `diff --git` and `---` (would drop git apply to traditional parser).
        "diff --git a/README.md b/README.md\n\
         \n\
         --- a/README.md 2026-01-01\n\
         +++ b/README.md 2026-01-01\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +fallback\n",
        // Mismatched `---`/`+++` paths relative to `diff --git` header.
        "diff --git a/README.md b/README.md\n\
         --- a/README.md 2026-01-01\n\
         +++ b/README.md 2026-01-01\n\
         @@ -1,2 +1,2 @@\n \
         # Demo\n\
         -hello\n\
         +mismatch\n",
    ];

    for text in crafted_patches {
        let patch = make_untrusted_patch(text);
        assert!(
            matches!(
                manager
                    .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
                    .await,
                Err(WorktreeError::InvalidPatch { .. })
            ),
            "crafted differential patch unexpectedly accepted:\n{text}"
        );
    }

    assert_eq!(
        fs::read_to_string(repo_dir.join("README.md")).unwrap(),
        "# Demo\nhello\n"
    );
    #[cfg(unix)]
    assert!(fs::symlink_metadata(repo_dir.join("ext-link")).is_ok());

    // Positive control: a real git diff with spaces in the filename (trailing tab marker) applies.
    let spaced_patch = make_untrusted_patch(
        "diff --git a/new file.md b/new file.md\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/new file.md\t\n\
         @@ -0,0 +1 @@\n\
         +hello spaced\n",
    );
    let report = manager
        .apply_captured_patch(&repo_dir, &spaced_patch, ApplyPatchOptions::default())
        .await
        .expect("real git diff with spaced filename applies cleanly");
    assert_eq!(report.status, PatchApplyStatus::Applied);
    assert_eq!(
        fs::read_to_string(repo_dir.join("new file.md")).unwrap(),
        "hello spaced\n"
    );
}

#[tokio::test]
async fn forged_dot_git_pointer_without_metadata_cannot_claim_or_mutate_external_repo() {
    let (_victim_tmp, victim_repo) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Create a legitimate external worktree and branch in `victim_repo`.
    let external_tmp = TempDir::new().unwrap();
    let victim_wt = external_tmp.path().join("victim-wt");
    run_test_git(
        &victim_repo,
        &[
            "worktree",
            "add",
            "-b",
            "victim-protected",
            victim_wt.to_str().unwrap(),
        ],
    );
    let victim_pointer = fs::read_to_string(victim_wt.join(".git")).unwrap();

    // Case 1: forged `.git` pointing to a real worktree admin dir whose `gitdir` back-pointer
    // points elsewhere, with `.oms-meta/<id>.json` completely absent.
    let forged_backptr_id = WorktreeId::parse("forged-backptr").unwrap();
    let forged_backptr_dir = manager.worktree_root().join(forged_backptr_id.as_str());
    fs::create_dir_all(&forged_backptr_dir).unwrap();
    fs::write(forged_backptr_dir.join(".git"), &victim_pointer).unwrap();

    // Case 2: forged `.git` pointing to a non-worktree directory inside `victim_repo/.git`.
    let forged_non_wt_id = WorktreeId::parse("forged-non-wt").unwrap();
    let forged_non_wt_dir = manager.worktree_root().join(forged_non_wt_id.as_str());
    fs::create_dir_all(&forged_non_wt_dir).unwrap();
    fs::write(
        forged_non_wt_dir.join(".git"),
        format!(
            "gitdir: {}\n",
            victim_repo
                .join(".git")
                .join("refs")
                .join("heads")
                .display()
        ),
    )
    .unwrap();

    assert!(
        manager.list(Some(&victim_repo)).unwrap().is_empty(),
        "forged `.git` pointers must never be attributed to victim_repo"
    );
    let listed = manager.list(None).unwrap();
    assert_eq!(listed.len(), 2);
    for entry in &listed {
        assert!(entry.is_orphaned(), "entry should be orphaned: {entry:?}");
        assert!(entry.source_dir.is_none());
        assert!(entry.branch.is_none());
    }

    // Removing forged entries must only delete the directory inside `worktree_root` and leave
    // `victim_repo`'s branch and worktree untouched.
    for id in [forged_backptr_id, forged_non_wt_id] {
        manager
            .remove(RemoveWorktreeRequest {
                id,
                force: true,
                delete_branch: true,
                force_delete_branch: true,
            })
            .await
            .expect("removing forged entry succeeds locally");
    }
    let victim_branches = run_test_git(&victim_repo, &["branch", "--list", "victim-protected"]);
    assert!(
        victim_branches.contains("victim-protected"),
        "victim_repo branch must survive forged worktree removal"
    );
    assert!(victim_wt.is_dir(), "victim external worktree must survive");

    // Positive control: a legitimate linked worktree under `worktree_root` whose `.oms-meta`
    // sidecar is removed still passes back-pointer verification and remains attributed cleanly.
    let (_real_tmp, real_repo) = create_test_git_repo();
    let legit = manager
        .add(AddWorktreeRequest::for_branch(
            &real_repo,
            BranchName::parse("feat/verified-backptr").unwrap(),
        ))
        .await
        .unwrap();
    fs::remove_file(
        manager
            .worktree_root()
            .join(".oms-meta")
            .join(format!("{}.json", legit.id.as_str())),
    )
    .unwrap();
    let real_entries = manager.list(Some(&real_repo)).unwrap();
    assert_eq!(real_entries.len(), 1);
    assert_eq!(real_entries[0].id, legit.id);
    assert!(!real_entries[0].is_orphaned());
}

#[tokio::test]
async fn existing_branch_worktree_records_branch_tip_for_status_remove_and_keep_changes() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Create `feat/older` at the initial commit, then advance `main` (`HEAD`) by one commit.
    let branch = BranchName::parse("feat/older").unwrap();
    run_test_git(&repo_dir, &["branch", branch.as_str()]);
    let branch_tip = run_test_git(&repo_dir, &["rev-parse", &branch.full_ref()]);

    fs::write(repo_dir.join("README.md"), "# Demo\nmain advanced\n").unwrap();
    run_test_git(&repo_dir, &["add", "README.md"]);
    run_test_git(&repo_dir, &["commit", "--quiet", "-m", "advance main"]);
    let head_sha = run_test_git(&repo_dir, &["rev-parse", "HEAD"]);
    assert_ne!(branch_tip, head_sha);

    // Attach existing branch: base_commit must equal branch tip, not HEAD.
    let mut attach_req = AddWorktreeRequest::for_branch(&repo_dir, branch.clone());
    attach_req.checkout_mode = WorktreeCheckoutMode::ExistingBranch {
        branch: branch.clone(),
    };
    let attached = manager
        .add(attach_req)
        .await
        .expect("attach existing branch");
    let recorded_base = match &attached.strategy {
        MaterializedStrategy::GitWorktree { base_commit, .. } => base_commit.clone(),
        MaterializedStrategy::ReflinkCopy { .. } => panic!("expected git worktree"),
    };
    assert_eq!(recorded_base.as_str(), branch_tip);

    // Status immediately after checkout must report `moved: false`.
    let status = manager
        .status(&attached.path, Some(&branch), Some(&recorded_base))
        .await
        .unwrap();
    assert!(!status.moved, "unmoved ExistingBranch reported moved=true");
    assert!(!status.dirty);
    assert!(!status.off_branch);

    // Removing with `delete_branch: true, force_delete_branch: false` must delete the unmoved branch.
    let removed = manager
        .remove(RemoveWorktreeRequest {
            id: attached.id,
            force: true,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("remove unmoved existing branch worktree");
    assert_eq!(removed.deleted_branch.as_ref(), Some(&branch));
    assert!(removed.kept_branch.is_none());

    // Recreate `feat/older` at the earlier commit (`HEAD~1`) and verify `keep_changes: true`
    // diffs against `branch`'s commit so applying carried edits onto `branch` succeeds cleanly.
    run_test_git(&repo_dir, &["branch", branch.as_str(), "HEAD~1"]);
    fs::write(repo_dir.join("README.md"), "# Demo\ncarried edit\n").unwrap();
    let mut keep_req = AddWorktreeRequest::for_branch(&repo_dir, branch.clone());
    keep_req.checkout_mode = WorktreeCheckoutMode::ExistingBranch {
        branch: branch.clone(),
    };
    keep_req.keep_changes = true;
    let carried = manager
        .add(keep_req)
        .await
        .expect("ExistingBranch with keep_changes diffs against branch tip");
    assert_eq!(
        fs::read_to_string(carried.path.join("README.md")).unwrap(),
        "# Demo\ncarried edit\n"
    );
}

#[tokio::test]
async fn snapshot_exclusions_match_dotenv_and_extra_names_using_cross_platform_name_keys() {
    let src_tmp = TempDir::new().unwrap();
    let src_dir = src_tmp.path().join("workspace");
    fs::create_dir_all(src_dir.join("SECRETS")).unwrap();
    fs::create_dir_all(src_dir.join("sec\u{200d}rets")).unwrap();
    fs::create_dir_all(src_dir.join("public")).unwrap();

    fs::write(src_dir.join(".e\u{200d}nv"), "SECRET=hfs-invisible\n").unwrap();
    fs::write(src_dir.join(".e\u{200d}nv.local"), "SECRET=local\n").unwrap();
    fs::write(
        src_dir.join(".e\u{200d}nv.example"),
        "SECRET=spoofed-template\n",
    )
    .unwrap();
    fs::write(src_dir.join(".env.example"), "SAFE_TEMPLATE=1\n").unwrap();
    fs::write(src_dir.join("SECRETS/key.pem"), "private-key\n").unwrap();
    fs::write(src_dir.join("sec\u{200d}rets/token.txt"), "private-token\n").unwrap();
    fs::write(src_dir.join("public/ok.txt"), "visible\n").unwrap();

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let mut req = AddWorktreeRequest::for_snapshot(
        &src_dir,
        WorktreeSlug::parse("name-key-exclusions").unwrap(),
    );
    req.copy_limits = Some(CopyLimits {
        extra_excluded_names: vec!["secrets".to_owned()],
        ..CopyLimits::default()
    });
    let created = manager.add(req).await.expect("snapshot succeeds");

    assert!(!created.path.join(".e\u{200d}nv").exists());
    assert!(!created.path.join(".e\u{200d}nv.local").exists());
    assert!(!created.path.join(".e\u{200d}nv.example").exists());
    assert!(!created.path.join("SECRETS").exists());
    assert!(!created.path.join("sec\u{200d}rets").exists());
    assert_eq!(
        fs::read_to_string(created.path.join(".env.example")).unwrap(),
        "SAFE_TEMPLATE=1\n"
    );
    assert_eq!(
        fs::read_to_string(created.path.join("public/ok.txt")).unwrap(),
        "visible\n"
    );

    // Symlink pointing to an HFS+ invisible `.env` alias is also rejected fail-closed.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".e\u{200d}nv", src_dir.join("env-alias")).unwrap();
        let sym_req = AddWorktreeRequest::for_snapshot(
            &src_dir,
            WorktreeSlug::parse("symlink-env-alias").unwrap(),
        );
        assert!(matches!(
            manager.add(sym_req).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
    }
}

#[tokio::test]
async fn reflink_strategy_propagates_bare_and_unsafe_repo_errors_and_preserves_tracked_gitignored_edits()
 {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Bare repository under explicit `WorktreeStrategy::ReflinkCopy` must fail closed instead of
    // swallowing `BareRepository` as a plain non-git directory.
    let bare_tmp = TempDir::new().unwrap();
    let bare_dir = bare_tmp.path().join("bare.git");
    fs::create_dir_all(&bare_dir).unwrap();
    run_test_git(&bare_dir, &["init", "--bare", "--quiet"]);

    let bare_snap =
        AddWorktreeRequest::for_snapshot(&bare_dir, WorktreeSlug::parse("bare-reflink").unwrap());
    assert!(matches!(
        manager.add(bare_snap).await,
        Err(WorktreeError::BareRepository { .. })
    ));

    let mut bare_iso =
        IsolatedRunRequest::new(IsolationRunId::parse("bare-iso").unwrap(), &bare_dir);
    bare_iso.strategy = WorktreeStrategy::ReflinkCopy;
    assert!(matches!(
        manager.prepare_isolated_run(bare_iso).await,
        Err(WorktreeError::BareRepository { .. })
    ));

    // Tracked-but-gitignored files inside a `ReflinkCopy` sandbox must capture edits and
    // deletions while still ignoring brand-new untracked ignored build artifacts.
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    fs::create_dir_all(repo_dir.join("sub")).unwrap();
    fs::write(repo_dir.join(".gitignore"), "*.ignored\n").unwrap();
    fs::write(repo_dir.join("pinned.ignored"), "initial tracked ignored\n").unwrap();
    fs::write(
        repo_dir.join("sub/item[1].ignored"),
        "literal pathspec v1\n",
    )
    .unwrap();
    run_test_git(&repo_dir, &["add", ".gitignore"]);
    run_test_git(
        &repo_dir,
        &["add", "-f", "pinned.ignored", "sub/item[1].ignored"],
    );
    run_test_git(
        &repo_dir,
        &["commit", "--quiet", "-m", "track ignored files"],
    );

    let mut iso_req = IsolatedRunRequest::new(
        IsolationRunId::parse("reflink-tracked-ignored").unwrap(),
        &repo_dir,
    );
    iso_req.strategy = WorktreeStrategy::ReflinkCopy;
    let iso = manager
        .prepare_isolated_run(iso_req)
        .await
        .expect("prepare reflink isolated run");

    fs::write(
        iso.workspace_path.join("pinned.ignored"),
        "edited tracked ignored\n",
    )
    .unwrap();
    fs::write(
        iso.workspace_path.join("sub/item[1].ignored"),
        "literal pathspec v2\n",
    )
    .unwrap();
    fs::write(
        iso.workspace_path.join("scratch.ignored"),
        "new ignored artifact\n",
    )
    .unwrap();

    let snap_status = manager
        .status(&iso.workspace_path, None, None)
        .await
        .expect("snapshot status");
    assert!(snap_status.dirty);
    assert_eq!(
        snap_status.changed_files,
        vec![
            "pinned.ignored".to_owned(),
            "sub/item[1].ignored".to_owned()
        ]
    );

    let patch = manager
        .capture_patch(&iso, CapturePatchOptions::default())
        .await
        .expect("capture reflink patch");
    let touched: Vec<&str> = patch
        .touched_files
        .iter()
        .map(RelativeResourcePath::as_str)
        .collect();
    assert_eq!(touched, vec!["pinned.ignored", "sub/item[1].ignored"]);

    let branch_outcome = manager
        .capture_branch(
            &iso,
            CaptureBranchOptions::new(BranchName::parse("oms/task/reflink-ignored").unwrap()),
        )
        .await
        .expect("capture branch with tracked-but-gitignored edits");
    assert!(matches!(
        branch_outcome,
        CapturedBranchOutcome::Committed(_)
    ));
    assert_eq!(
        run_test_git(
            &repo_dir,
            &["show", "oms/task/reflink-ignored:pinned.ignored"]
        ),
        "edited tracked ignored"
    );

    let applied = manager
        .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
        .await
        .expect("apply tracked-but-gitignored patch");
    assert_eq!(applied.status, PatchApplyStatus::Applied);
    assert_eq!(
        fs::read_to_string(repo_dir.join("pinned.ignored")).unwrap(),
        "edited tracked ignored\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("sub/item[1].ignored")).unwrap(),
        "literal pathspec v2\n"
    );
    assert!(!repo_dir.join("scratch.ignored").exists());

    // Deleting a tracked-but-gitignored file in the `ReflinkCopy` sandbox is also captured.
    fs::remove_file(iso.workspace_path.join("pinned.ignored")).unwrap();
    let delete_patch = manager
        .capture_patch(&iso, CapturePatchOptions::default())
        .await
        .expect("capture deletion of tracked-but-gitignored file");
    assert!(delete_patch.patch_text.contains("deleted file mode"));
    assert!(
        delete_patch
            .touched_files
            .iter()
            .any(|path| path.as_str() == "pinned.ignored")
    );

    manager.cleanup_isolated_run(&iso).await.unwrap();
}
