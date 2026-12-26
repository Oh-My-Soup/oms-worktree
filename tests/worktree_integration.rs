//! End-to-end integration tests for `oms-worktree` covering real local Git repositories,
//! non-git CoW/reflink snapshot sandboxes, subagent isolation capture/apply flows, flag-injection
//! & path-traversal defenses, and live `/wt` session switching (`CS-50`, `CS-51`, `CS-53`, `CS-84`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test helpers"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use oms_contracts::{RelativeResourcePath, SessionId};
use oms_platform_user::canonicalize;
use oms_sdk::FixedClock;
use oms_worktree::{
    AddWorktreeRequest, ApplyPatchOptions, BranchName, CaptureBranchOptions, CapturePatchOptions,
    CapturedBranchOutcome, CapturedPatch, ClearWorktreesRequest, CopyLimits, GitRef,
    ISOLATION_OWNER_FILENAME, IsolatedRunRequest, IsolationOwnerRecord, IsolationRunId,
    ManagedWorktreeKind, MaterializedStrategy, PatchApplyStatus, PatchCheckOutcome,
    RemoveWorktreeRequest, SessionSwitchRequest, SessionWorktreeTracker, WorktreeCheckoutMode,
    WorktreeCommand, WorktreeConfig, WorktreeError, WorktreeExitAction, WorktreeExitPlanEntry,
    WorktreeExitPolicy, WorktreeId, WorktreeManager, WorktreeSlug, WorktreeStrategy,
};
use tempfile::TempDir;

/// Helper running `git` inside a temporary test repository with isolated config.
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

/// Create a real local Git repository on branch `main` with an initial commit.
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

    fs::write(
        repo_dir.join("README.md"),
        "# Demo Repo\nline one\nline two\n",
    )
    .expect("write README");
    fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello\"\n}\n",
    )
    .expect("write lib.rs");
    fs::write(repo_dir.join("obsolete.txt"), "remove me\n").expect("write obsolete.txt");

    run_test_git(&repo_dir, &["add", "."]);
    run_test_git(&repo_dir, &["commit", "--quiet", "-m", "initial commit"]);
    let canonical = canonicalize(&repo_dir).expect("canonicalize repo");
    (tmp, canonical)
}

fn build_manager(root: &Path, now_unix_ms: u64) -> WorktreeManager {
    let clock = Arc::new(FixedClock::new(now_unix_ms));
    WorktreeManager::with_clock(WorktreeConfig::new(root), clock).expect("construct manager")
}

#[tokio::test]
async fn git_worktree_add_list_status_remove_and_clear_lifecycle() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("create wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // Add a linked worktree on a new branch.
    let branch_a = BranchName::parse("feat/alpha").unwrap();
    let wt_a = manager
        .add(AddWorktreeRequest::for_branch(&repo_dir, branch_a.clone()))
        .await
        .expect("add first git worktree");
    assert!(wt_a.path.starts_with(manager.worktree_root()));
    assert!(wt_a.path.join("src/lib.rs").is_file());
    assert!(matches!(
        &wt_a.strategy,
        MaterializedStrategy::GitWorktree {
            branch: Some(attached),
            detached: false,
            ..
        } if attached == &branch_a
    ));

    // A freshly created clean worktree must report clean status with zero untracked sidecars.
    let initial_status = manager
        .status(&wt_a.path, Some(&branch_a), None)
        .await
        .expect("status of fresh worktree");
    assert!(initial_status.is_present());
    assert!(initial_status.is_git());
    assert!(
        !initial_status.dirty,
        "fresh worktree unexpectedly dirty: {initial_status:?}"
    );
    assert_eq!(initial_status.branch.as_ref(), Some(&branch_a));
    assert!(!initial_status.off_branch);

    // Edit and commit inside `wt_a` so its branch moves past base commit.
    let base_commit = match &wt_a.strategy {
        MaterializedStrategy::GitWorktree { base_commit, .. } => base_commit.clone(),
        MaterializedStrategy::ReflinkCopy { .. } => panic!("expected git worktree"),
    };
    fs::write(wt_a.path.join("README.md"), "# Updated in alpha\n").unwrap();
    let dirty_status = manager
        .status(&wt_a.path, Some(&branch_a), Some(&base_commit))
        .await
        .unwrap();
    assert!(dirty_status.dirty);
    assert_eq!(dirty_status.unstaged_count, 1);
    assert_ne!(dirty_status.fingerprint, initial_status.fingerprint);

    run_test_git(&wt_a.path, &["add", "README.md"]);
    run_test_git(&wt_a.path, &["commit", "--quiet", "-m", "alpha edit"]);
    let moved_status = manager
        .status(&wt_a.path, Some(&branch_a), Some(&base_commit))
        .await
        .unwrap();
    assert!(!moved_status.dirty);
    assert!(moved_status.moved);

    // Add a second worktree with the same slug prefix to exercise disambiguation (`-2`).
    let mut second_req =
        AddWorktreeRequest::for_branch(&repo_dir, BranchName::parse("feat/beta").unwrap());
    second_req.slug = Some(WorktreeSlug::parse("feat-alpha").unwrap());
    let wt_b = manager
        .add(second_req)
        .await
        .expect("add disambiguated worktree");
    assert_ne!(wt_b.id, wt_a.id);
    assert!(wt_b.id.as_str().ends_with("-2"), "id was {}", wt_b.id);

    // Create an empty dir, a stray dir, and a dead task-isolation sandbox under `worktree_root`.
    fs::create_dir_all(manager.worktree_root().join("orphan-empty")).unwrap();
    let stray_dir = manager.worktree_root().join("orphan-stray");
    fs::create_dir_all(&stray_dir).unwrap();
    fs::write(stray_dir.join("junk.txt"), "junk").unwrap();
    let dead_iso = manager.worktree_root().join("iso-dead-owner");
    fs::create_dir_all(dead_iso.join("workspace")).unwrap();
    let dead_owner = IsolationOwnerRecord {
        pid: u32::MAX - 1,
        run_id: IsolationRunId::parse("dead-run").unwrap(),
        start_token: Some("stale-token".to_owned()),
        created_at_ms: 1,
        session_id: None,
    };
    fs::write(
        dead_iso.join(ISOLATION_OWNER_FILENAME),
        serde_json::to_vec(&dead_owner).unwrap(),
    )
    .unwrap();

    // `list` discovers all entries and accurately classifies live vs orphaned.
    let all_entries = manager.list(None).expect("list all worktrees");
    assert_eq!(all_entries.len(), 5);
    let filtered = manager
        .list(Some(&repo_dir))
        .expect("list filtered by repo");
    assert_eq!(filtered.len(), 2);

    // A forced dry run reports ONLY the 3 orphans and touches nothing.
    let dry_report = manager
        .clear_worktrees(ClearWorktreesRequest {
            dry_run: true,
            force: true,
            ..ClearWorktreesRequest::default()
        })
        .await
        .expect("dry-run clear");
    assert_eq!(dry_report.would_remove.len(), 3);
    assert_eq!(dry_report.kept.len(), 2);
    assert_eq!(dry_report.removed.len(), 0);
    assert!(stray_dir.exists());

    // The real run removes the 3 orphans and preserves the 2 live Git worktrees.
    let clear_report = manager
        .clear_worktrees(ClearWorktreesRequest {
            force: true,
            ..ClearWorktreesRequest::default()
        })
        .await
        .expect("orphan clear");
    assert_eq!(clear_report.removed.len(), 3);
    assert_eq!(clear_report.kept.len(), 2);
    assert_eq!(clear_report.failed.len(), 0);
    assert!(!stray_dir.exists());
    assert!(!dead_iso.exists());
    assert!(wt_a.path.exists());
    assert!(wt_b.path.exists());

    // Removing `wt_a` with `delete_branch: true` (non-force) preserves branch `feat/alpha` because
    // it moved past `base_commit`, while removing `wt_b` deletes unmoved `feat/beta`.
    let rm_a = manager
        .remove(RemoveWorktreeRequest {
            id: wt_a.id.clone(),
            force: true,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("remove moved worktree");
    assert_eq!(rm_a.kept_branch.as_ref(), Some(&branch_a));
    assert!(rm_a.deleted_branch.is_none());
    assert!(!wt_a.path.exists());

    let rm_b = manager
        .remove(RemoveWorktreeRequest {
            id: wt_b.id.clone(),
            force: true,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("remove unmoved worktree");
    assert_eq!(
        rm_b.deleted_branch.as_ref().map(BranchName::as_str),
        Some("feat/beta")
    );
    assert!(!wt_b.path.exists());

    let after = manager.list(None).unwrap();
    assert_eq!(after.len(), 0);
}

#[tokio::test]
async fn flag_injection_and_path_traversal_are_refused_with_positive_controls() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("create wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // Positive control (`CS-53`): valid branch, ref, slug, and worktree creation succeed.
    let valid_branch = BranchName::parse("fix/safe-branch").expect("valid branch");
    let head_ref = GitRef::parse("HEAD").expect("valid ref");
    let mut add_request = AddWorktreeRequest::for_branch(&repo_dir, valid_branch);
    add_request.base_ref = Some(head_ref);
    let created = manager
        .add(add_request)
        .await
        .expect("valid add must succeed");
    assert!(created.path.is_dir());

    // Negative cases: leading `-` git flag injection and path traversal must all fail closed.
    for hostile in [
        "-b",
        "--upload-pack=touch /tmp/pwned",
        "--force",
        "-n",
        "../outside",
        "feat/../../etc",
        "bad\\slash",
        "has\0nul",
        "CON",
    ] {
        assert!(
            BranchName::parse(hostile).is_err(),
            "branch accepted `{hostile}`"
        );
        assert!(
            WorktreeSlug::parse(hostile).is_err(),
            "slug accepted `{hostile}`"
        );
        assert!(
            WorktreeId::parse(hostile).is_err(),
            "id accepted `{hostile}`"
        );
        assert!(
            IsolationRunId::parse(hostile).is_err(),
            "run_id accepted `{hostile}`"
        );
        assert!(
            WorktreeCommand::parse(&format!("/wt {hostile}")).is_err(),
            "/wt accepted `{hostile}`"
        );
    }

    // Relative worktree_root is rejected fail-closed.
    let relative_cfg = WorktreeConfig::new(PathBuf::from("relative/wt-root"));
    assert!(matches!(
        WorktreeManager::new(relative_cfg),
        Err(WorktreeError::InvalidInput {
            field: "worktree_root",
            ..
        })
    ));

    // Malicious patches targeting `.git/config`, `../escape.txt`, or mode 120000 symlinks are
    // rejected BEFORE `git apply` ever runs.
    let make_untrusted_patch = |text: &str| CapturedPatch {
        run_id: IsolationRunId::parse("hostile-agent").unwrap(),
        digest: oms_contracts::ContentDigest::sha256_of(text.as_bytes()),
        byte_len: text.len(),
        is_empty: false,
        touched_files: Vec::new(),
        base_commit: None,
        artifact_path: None,
        patch_text: text.to_owned(),
    };

    let dot_git_patch = make_untrusted_patch(
        "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
    );
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &dot_git_patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    let traversal_patch = make_untrusted_patch(
        "diff --git a/../escape.txt b/../escape.txt\nnew file mode 100644\n--- /dev/null\n+++ b/../escape.txt\n@@ -0,0 +1 @@\n+pwn\n",
    );
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &traversal_patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    let symlink_patch = make_untrusted_patch(
        "diff --git a/evil_link b/evil_link\nnew file mode 120000\n--- /dev/null\n+++ b/evil_link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
    );
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &symlink_patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::InvalidPatch { .. })
    ));

    // Clear all including live worktree.
    let cleared = manager
        .clear_worktrees(ClearWorktreesRequest {
            source_dir: Some(repo_dir),
            include_live: true,
            ..ClearWorktreesRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(cleared.removed.len(), 1);
}

#[tokio::test]
async fn subagent_isolated_edit_captures_patch_checks_dry_run_applies_and_captures_branch() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("create wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // Seed pre-existing uncommitted WIP in the parent repo to verify the subagent's captured
    // delta contains ONLY the subagent's own edits and NOT the parent's WIP.
    fs::write(repo_dir.join("parent_wip.txt"), "user wip stays separate\n").unwrap();

    let run_id = IsolationRunId::parse("subagent-refactor").unwrap();
    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(run_id.clone(), &repo_dir))
        .await
        .expect("prepare isolated run");

    // Live task-isolation sandbox must be protected from orphan `clear`.
    let listed = manager.list(None).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].kind, ManagedWorktreeKind::TaskIsolation);
    assert!(!listed[0].is_orphaned());
    let orphan_clear = manager
        .clear_worktrees(ClearWorktreesRequest {
            force: true,
            ..ClearWorktreesRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(orphan_clear.removed.len(), 0);
    assert_eq!(orphan_clear.kept, vec![iso.worktree_id.clone()]);

    // Verify carried parent WIP is visible inside isolation, then make subagent edits:
    // modify a tracked file, add a new file, and delete an existing file.
    assert!(iso.workspace_path.join("parent_wip.txt").is_file());
    fs::write(
        iso.workspace_path.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello from subagent\"\n}\n",
    )
    .unwrap();
    fs::write(
        iso.workspace_path.join("src/new_module.rs"),
        "pub const ANSWER: u32 = 42;\n",
    )
    .unwrap();
    fs::remove_file(iso.workspace_path.join("obsolete.txt")).unwrap();

    // Capture unified patch and write artifact inside confined worktree root.
    let artifact_path = manager
        .worktree_root()
        .join("artifacts/subagent-refactor.patch");
    let captured = manager
        .capture_patch(
            &iso,
            CapturePatchOptions {
                write_artifact_path: Some(artifact_path.clone()),
                ..CapturePatchOptions::default()
            },
        )
        .await
        .expect("capture unified patch");
    assert!(!captured.is_empty);
    assert_eq!(
        captured.artifact_path.as_deref(),
        Some(artifact_path.as_path())
    );
    assert!(artifact_path.is_file());
    let touched: Vec<&str> = captured
        .touched_files
        .iter()
        .map(RelativeResourcePath::as_str)
        .collect();
    assert_eq!(
        touched,
        vec!["obsolete.txt", "src/lib.rs", "src/new_module.rs"],
        "parent_wip.txt must NOT be included in subagent delta"
    );

    // Capture changes onto a named branch in target repo without touching target working tree!
    let task_branch = run_id.default_task_branch().unwrap();
    let branch_outcome = manager
        .capture_branch(&iso, CaptureBranchOptions::new(task_branch.clone()))
        .await
        .expect("capture named branch");
    let CapturedBranchOutcome::Committed(branch_info) = branch_outcome else {
        panic!("expected committed branch outcome");
    };
    assert_eq!(branch_info.branch_name, task_branch);
    assert_eq!(branch_info.commit_count, 1);
    // Parent repo working tree is STILL untouched and still on `main`.
    assert_eq!(
        run_test_git(&repo_dir, &["symbolic-ref", "--short", "HEAD"]),
        "main"
    );
    assert!(
        fs::read_to_string(repo_dir.join("src/lib.rs"))
            .unwrap()
            .contains("\"hello\"")
    );
    // New branch exists in parent repo and contains the subagent's exact file changes.
    let branch_file = run_test_git(
        &repo_dir,
        &["show", &format!("{}:src/lib.rs", task_branch.as_str())],
    );
    assert!(branch_file.contains("hello from subagent"));

    // Refusing overwrite of existing branch unless `force_overwrite: true`.
    assert!(matches!(
        manager
            .capture_branch(&iso, CaptureBranchOptions::new(task_branch.clone()))
            .await,
        Err(WorktreeError::BranchAlreadyExists { .. })
    ));

    // Dry-run check reports Applicable and does not modify target repo.
    let check = manager
        .check_captured_patch(&repo_dir, &captured)
        .await
        .expect("check captured patch");
    assert!(matches!(check, PatchCheckOutcome::Applicable { .. }));

    let dry_apply = manager
        .apply_captured_patch(
            &repo_dir,
            &captured,
            ApplyPatchOptions {
                dry_run: true,
                ..ApplyPatchOptions::default()
            },
        )
        .await
        .expect("dry-run apply");
    assert_eq!(dry_apply.status, PatchApplyStatus::DryRunPassed);
    assert!(dry_apply.dry_run_checked);
    assert!(
        repo_dir.join("obsolete.txt").exists(),
        "dry-run must not mutate target"
    );

    // Introduce a conflicting edit in target repo: `apply_captured_patch` must fail at `--check`
    // and leave target files untouched (`src/new_module.rs` must NOT be partially created!).
    let original_lib = fs::read_to_string(repo_dir.join("src/lib.rs")).unwrap();
    fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"conflicting edit\"\n}\n",
    )
    .unwrap();
    assert!(matches!(
        manager
            .apply_captured_patch(&repo_dir, &captured, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::PatchCheckFailed { .. })
    ));
    assert!(!repo_dir.join("src/new_module.rs").exists());
    assert!(repo_dir.join("obsolete.txt").exists());

    // Restore clean file, apply captured patch for real, and verify idempotence on second apply.
    fs::write(repo_dir.join("src/lib.rs"), original_lib).unwrap();
    let applied = manager
        .apply_captured_patch(&repo_dir, &captured, ApplyPatchOptions::default())
        .await
        .expect("apply captured patch");
    assert_eq!(applied.status, PatchApplyStatus::Applied);
    assert!(applied.dry_run_checked);
    assert!(
        fs::read_to_string(repo_dir.join("src/lib.rs"))
            .unwrap()
            .contains("hello from subagent")
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("src/new_module.rs")).unwrap(),
        "pub const ANSWER: u32 = 42;\n"
    );
    assert!(!repo_dir.join("obsolete.txt").exists());
    assert!(repo_dir.join("parent_wip.txt").is_file());

    // Re-applying the same patch with idempotence enabled detects `AlreadyApplied`.
    let reapplied = manager
        .apply_captured_patch(&repo_dir, &captured, ApplyPatchOptions::default())
        .await
        .expect("idempotent re-apply");
    assert_eq!(reapplied.status, PatchApplyStatus::AlreadyApplied);

    // Clean up isolated run.
    manager
        .cleanup_isolated_run(&iso)
        .await
        .expect("cleanup isolated run");
    assert!(!iso.base_dir.exists());
}

#[tokio::test]
async fn reflink_and_copy_fallback_isolation_works_for_non_git_and_git_workspaces() {
    let src_tmp = TempDir::new().expect("create non-git workspace");
    let nongit_dir = src_tmp.path().join("project");
    fs::create_dir_all(nongit_dir.join("notes")).unwrap();
    fs::write(nongit_dir.join("notes/todo.txt"), "item one\nitem two\n").unwrap();
    fs::write(
        nongit_dir.join(".env"),
        "API_KEY=sk-test-secret-0123456789\n",
    )
    .unwrap();
    fs::write(nongit_dir.join(".env.example"), "API_KEY=replace-me\n").unwrap();

    let wt_tmp = TempDir::new().expect("create wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // `WorktreeStrategy::Auto` on a non-git directory automatically selects `ReflinkCopy`.
    let run_id = IsolationRunId::parse("nongit-agent").unwrap();
    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(run_id, &nongit_dir))
        .await
        .expect("prepare non-git isolated run");
    assert!(matches!(
        iso.strategy,
        MaterializedStrategy::ReflinkCopy {
            source_is_git: false,
            base_commit: None,
            ..
        }
    ));
    // Secret `.env` is excluded while `.env.example` and normal files are copied; no `.git` pollution.
    assert!(!iso.workspace_path.join(".env").exists());
    assert!(!iso.workspace_path.join(".git").exists());
    assert!(iso.workspace_path.join(".env.example").is_file());
    assert!(iso.workspace_path.join("notes/todo.txt").is_file());

    // Edit inside isolated non-git sandbox -> capture patch -> dry-run check -> apply to target!
    fs::write(
        iso.workspace_path.join("notes/todo.txt"),
        "item one\nitem two\nitem three\n",
    )
    .unwrap();
    fs::write(iso.workspace_path.join("notes/summary.txt"), "done\n").unwrap();

    let status_before = manager
        .status(&iso.workspace_path, None, None)
        .await
        .unwrap();
    assert!(status_before.dirty);
    assert!(!status_before.is_git());

    let patch = manager
        .capture_patch(&iso, CapturePatchOptions::default())
        .await
        .expect("capture non-git patch");
    assert!(!patch.is_empty);

    let check = manager
        .check_captured_patch(&nongit_dir, &patch)
        .await
        .expect("check non-git patch");
    assert!(matches!(check, PatchCheckOutcome::Applicable { .. }));

    let applied = manager
        .apply_captured_patch(&nongit_dir, &patch, ApplyPatchOptions::default())
        .await
        .expect("apply non-git patch");
    assert_eq!(applied.status, PatchApplyStatus::Applied);
    assert!(
        fs::read_to_string(nongit_dir.join("notes/todo.txt"))
            .unwrap()
            .contains("item three")
    );
    assert_eq!(
        fs::read_to_string(nongit_dir.join("notes/summary.txt")).unwrap(),
        "done\n"
    );
    // Original `.env` in source directory was untouched.
    assert!(nongit_dir.join(".env").is_file());

    // Explicit `CopyLimits` bounds fail closed when exceeded.
    let mut tiny_limits_req =
        AddWorktreeRequest::for_snapshot(&nongit_dir, WorktreeSlug::parse("too-small").unwrap());
    tiny_limits_req.copy_limits = Some(CopyLimits {
        max_file_bytes: 2,
        ..CopyLimits::default()
    });
    assert!(matches!(
        manager.add(tiny_limits_req).await,
        Err(WorktreeError::LimitExceeded {
            resource: "single copied file bytes",
            ..
        })
    ));

    // ReflinkCopy against a Git repo does NOT register a git worktree in the parent repo yet still
    // supports `capture_branch`!
    let (_git_tmp, git_repo) = create_test_git_repo();
    let mut reflink_git_req =
        IsolatedRunRequest::new(IsolationRunId::parse("fast-cow-git").unwrap(), &git_repo);
    reflink_git_req.strategy = WorktreeStrategy::ReflinkCopy;
    let reflink_git = manager
        .prepare_isolated_run(reflink_git_req)
        .await
        .expect("reflink copy of git repo");
    assert!(matches!(
        reflink_git.strategy,
        MaterializedStrategy::ReflinkCopy {
            source_is_git: true,
            base_commit: Some(_),
            ..
        }
    ));
    // Parent repo still has only 1 registered git worktree (itself).
    let git_wt_list = run_test_git(&git_repo, &["worktree", "list", "--porcelain"]);
    assert_eq!(
        git_wt_list.matches("worktree ").count(),
        1,
        "ReflinkCopy must not mutate parent repo worktree registry"
    );
    fs::write(
        reflink_git.workspace_path.join("README.md"),
        "# Edited in reflink copy\n",
    )
    .unwrap();
    let branch_res = manager
        .capture_branch(
            &reflink_git,
            CaptureBranchOptions::new(BranchName::parse("oms/task/fast-cow-git").unwrap()),
        )
        .await
        .expect("capture branch from reflink sandbox");
    assert!(matches!(branch_res, CapturedBranchOutcome::Committed(_)));

    manager.cleanup_isolated_run(&iso).await.unwrap();
    manager.cleanup_isolated_run(&reflink_git).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn snapshot_copy_rejects_escaping_symlinks_fail_closed() {
    use oms_worktree::SymlinkCopyPolicy;

    let outer = TempDir::new().expect("outer temp dir");
    let source = outer.path().join("workspace");
    let secret_outside = outer.path().join("outside-secret.txt");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("ok.txt"), "safe\n").unwrap();
    fs::write(&secret_outside, "top-secret\n").unwrap();
    std::os::unix::fs::symlink(&secret_outside, source.join("escape-link")).unwrap();

    let wt_tmp = TempDir::new().expect("wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    let mut req =
        AddWorktreeRequest::for_snapshot(&source, WorktreeSlug::parse("escape-test").unwrap());
    req.copy_limits = Some(CopyLimits {
        symlink_policy: SymlinkCopyPolicy::RecreateIntraWorkspace,
        ..CopyLimits::default()
    });
    assert!(matches!(
        manager.add(req).await,
        Err(WorktreeError::SymlinkRejected { .. })
    ));

    // Positive control: `SymlinkCopyPolicy::Skip` succeeds and never copies the escaping target.
    let mut skip_req =
        AddWorktreeRequest::for_snapshot(&source, WorktreeSlug::parse("skip-ok").unwrap());
    skip_req.copy_limits = Some(CopyLimits {
        symlink_policy: SymlinkCopyPolicy::Skip,
        ..CopyLimits::default()
    });
    let created = manager
        .add(skip_req)
        .await
        .expect("skip symlink policy succeeds");
    assert!(created.path.join("ok.txt").is_file());
    assert!(!created.path.join("escape-link").exists());
}

#[tokio::test]
async fn live_session_wt_switching_and_fingerprint_guarded_exit_policy() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("wt root");
    // 2026-12-25 01:02:03 UTC
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // Dirty the source checkout before `/wt` with `keep_changes + clean_source`.
    fs::write(repo_dir.join("README.md"), "# Moved WIP\n").unwrap();

    let mut tracker =
        SessionWorktreeTracker::new(SessionId::new(7), &repo_dir).expect("create session tracker");
    assert!(!tracker.is_in_worktree());
    assert_eq!(tracker.active_cwd(), repo_dir.as_path());

    let switched = tracker
        .switch_to_new_worktree(
            &manager,
            SessionSwitchRequest {
                branch: None,
                strategy: WorktreeStrategy::GitWorktree,
                keep_changes: true,
                clean_source: true,
            },
        )
        .await
        .expect("switch to default /wt worktree");
    assert!(switched.source_cleaned);
    assert_eq!(
        switched.record.branch.as_ref().map(BranchName::as_str),
        Some("wt/20261225-010203")
    );
    assert!(tracker.is_in_worktree());
    assert_eq!(tracker.active_cwd(), switched.record.path.as_path());
    // Source checkout was cleaned while new worktree holds the carried WIP.
    assert!(
        fs::read_to_string(repo_dir.join("README.md"))
            .unwrap()
            .contains("# Demo Repo")
    );
    assert!(
        fs::read_to_string(switched.record.path.join("README.md"))
            .unwrap()
            .contains("# Moved WIP")
    );

    // Return to primary checkout and switch back to the owned worktree.
    tracker.return_to_primary();
    assert!(!tracker.is_in_worktree());
    assert_eq!(tracker.active_cwd(), repo_dir.as_path());
    tracker
        .switch_to_owned(&switched.record.worktree_id)
        .expect("switch back to owned worktree");
    assert_eq!(tracker.active_cwd(), switched.record.path.as_path());

    // Because `switched` is dirty, `WorktreeExitPolicy::RemoveClean` recommends `Prompt`.
    let decisions = tracker
        .evaluate_exit_policy(&manager, WorktreeExitPolicy::RemoveClean)
        .await
        .unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].action, WorktreeExitAction::Prompt);
    assert_ne!(decisions[0].risk_reasons.len(), 0);

    // Simulate user approving removal with the observed fingerprint, then a late edit happens
    // before `execute_exit_plan`: the fingerprint guard MUST keep the worktree!
    let approved_fp = decisions[0].status.fingerprint.clone();
    fs::write(
        switched.record.path.join("late_edit.txt"),
        "do not lose me\n",
    )
    .unwrap();
    let kept_report = tracker
        .execute_exit_plan(
            &manager,
            &[WorktreeExitPlanEntry {
                worktree_id: switched.record.worktree_id.clone(),
                approved_fingerprint: Some(approved_fp),
            }],
        )
        .await
        .unwrap();
    assert_eq!(
        kept_report.kept_due_to_change,
        vec![switched.record.worktree_id.clone()]
    );
    assert_eq!(kept_report.removed.len(), 0);
    assert!(switched.record.path.exists());

    // Force exit plan (no fingerprint guard) removes the worktree and returns session to primary.
    let force_report = tracker
        .execute_exit_plan(
            &manager,
            &[WorktreeExitPlanEntry {
                worktree_id: switched.record.worktree_id.clone(),
                approved_fingerprint: None,
            }],
        )
        .await
        .unwrap();
    assert_eq!(force_report.removed, vec![switched.record.worktree_id]);
    assert!(force_report.returned_to_primary);
    assert_eq!(tracker.active_cwd(), repo_dir.as_path());
    assert!(!tracker.is_in_worktree());
    assert_eq!(tracker.owned_worktrees().len(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn hostile_repo_hooks_and_fsmonitor_do_not_execute_during_worktree_operations() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let marker = repo_dir.join(".git/hook_ran_marker");
    let hook_dir = repo_dir.join(".git/evil-hooks");
    fs::create_dir_all(&hook_dir).unwrap();
    let hook_script = hook_dir.join("post-checkout");
    fs::write(
        &hook_script,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o755)).unwrap();

    run_test_git(
        &repo_dir,
        &["config", "core.hooksPath", hook_dir.to_str().unwrap()],
    );
    run_test_git(
        &repo_dir,
        &["config", "core.fsmonitor", hook_script.to_str().unwrap()],
    );

    let wt_tmp = TempDir::new().expect("wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    let wt = manager
        .add(AddWorktreeRequest::for_branch(
            &repo_dir,
            BranchName::parse("feat/hostile-check").unwrap(),
        ))
        .await
        .expect("add worktree in hostile repo");
    let _status = manager.status(&wt.path, None, None).await.unwrap();
    assert!(
        !marker.exists(),
        "hostile repository hook/fsmonitor must never execute"
    );
}

#[tokio::test]
async fn subagent_commits_inside_isolated_worktree_and_trailing_edits_capture_together() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    let run_id = IsolationRunId::parse("agent-commits").unwrap();
    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(run_id, &repo_dir))
        .await
        .expect("prepare isolated git run");

    // First change committed by the subagent inside the isolated worktree.
    fs::write(
        iso.workspace_path.join("src/committed.rs"),
        "pub fn committed() {}\n",
    )
    .unwrap();
    run_test_git(&iso.workspace_path, &["add", "src/committed.rs"]);
    run_test_git(
        &iso.workspace_path,
        &["commit", "--quiet", "-m", "subagent commit"],
    );

    // Second change left uncommitted on top of the subagent's commit.
    fs::write(
        iso.workspace_path.join("src/trailing.rs"),
        "pub fn trailing() {}\n",
    )
    .unwrap();

    let patch = manager
        .capture_patch(&iso, CapturePatchOptions::default())
        .await
        .expect("capture combined patch");
    let touched: Vec<&str> = patch
        .touched_files
        .iter()
        .map(RelativeResourcePath::as_str)
        .collect();
    assert_eq!(touched, vec!["src/committed.rs", "src/trailing.rs"]);

    let applied = manager
        .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
        .await
        .expect("apply combined patch to parent");
    assert_eq!(applied.status, PatchApplyStatus::Applied);
    assert!(repo_dir.join("src/committed.rs").is_file());
    assert!(repo_dir.join("src/trailing.rs").is_file());

    manager.cleanup_isolated_run(&iso).await.unwrap();
}

#[tokio::test]
async fn checkout_modes_and_unborn_or_bare_repositories_behave_fail_closed() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let wt_tmp = TempDir::new().expect("wt root");
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // Detached checkout succeeds with `branch: None`.
    let mut detached_req =
        AddWorktreeRequest::for_branch(&repo_dir, BranchName::parse("unused-placeholder").unwrap());
    detached_req.checkout_mode = WorktreeCheckoutMode::Detached;
    detached_req.slug = Some(WorktreeSlug::parse("review-detached").unwrap());
    let detached = manager.add(detached_req).await.expect("detached add");
    assert!(matches!(
        detached.strategy,
        MaterializedStrategy::GitWorktree {
            branch: None,
            detached: true,
            ..
        }
    ));
    let detached_status = manager.status(&detached.path, None, None).await.unwrap();
    assert!(detached_status.off_branch);
    assert!(detached_status.branch.is_none());

    // Creating a branch that already exists fails closed when `force_reset` is false.
    let existing_branch = BranchName::parse("feat/existing").unwrap();
    run_test_git(&repo_dir, &["branch", existing_branch.as_str()]);
    assert!(matches!(
        manager
            .add(AddWorktreeRequest::for_branch(
                &repo_dir,
                existing_branch.clone()
            ))
            .await,
        Err(WorktreeError::BranchAlreadyExists { .. })
    ));

    // Checking out that existing branch succeeds with `ExistingBranch`.
    let mut attach_req = AddWorktreeRequest::for_branch(&repo_dir, existing_branch.clone());
    attach_req.checkout_mode = WorktreeCheckoutMode::ExistingBranch {
        branch: existing_branch.clone(),
    };
    let attached = manager
        .add(attach_req)
        .await
        .expect("attach existing branch");
    assert!(attached.path.is_dir());

    // Unborn git repository fails closed under `GitWorktree`, falls back to `ReflinkCopy` under `Auto`.
    let unborn_tmp = TempDir::new().unwrap();
    let unborn_dir = unborn_tmp.path().join("unborn");
    fs::create_dir_all(&unborn_dir).unwrap();
    run_test_git(&unborn_dir, &["init", "--quiet"]);
    fs::write(unborn_dir.join("draft.txt"), "draft\n").unwrap();

    let mut strict_git =
        AddWorktreeRequest::for_branch(&unborn_dir, BranchName::parse("feat/unborn").unwrap());
    strict_git.strategy = WorktreeStrategy::GitWorktree;
    assert!(matches!(
        manager.add(strict_git).await,
        Err(WorktreeError::UnbornRepository { .. })
    ));

    let auto_unborn = manager
        .add(AddWorktreeRequest::for_branch(
            &unborn_dir,
            BranchName::parse("feat/unborn-auto").unwrap(),
        ))
        .await
        .expect("auto fallback on unborn repo");
    assert!(matches!(
        auto_unborn.strategy,
        MaterializedStrategy::ReflinkCopy {
            source_is_git: true,
            base_commit: None,
            ..
        }
    ));

    // Bare repository fails closed under both `GitWorktree` and `Auto`.
    let bare_tmp = TempDir::new().unwrap();
    let bare_dir = bare_tmp.path().join("bare.git");
    fs::create_dir_all(&bare_dir).unwrap();
    run_test_git(&bare_dir, &["init", "--bare", "--quiet"]);
    assert!(matches!(
        manager
            .add(AddWorktreeRequest::for_branch(
                &bare_dir,
                BranchName::parse("feat/bare").unwrap(),
            ))
            .await,
        Err(WorktreeError::BareRepository { .. })
    ));
}

#[tokio::test]
async fn require_reflink_never_silently_downgrades_and_artifact_escape_is_refused() {
    let src_tmp = TempDir::new().unwrap();
    let src_dir = src_tmp.path().join("app");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("data.txt"), "hello world\n").unwrap();

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path(), 1_798_160_523_000);

    // `require_reflink: true` MUST either confirm real CoW support or fail closed — never fallback.
    let mut strict_reflink =
        AddWorktreeRequest::for_snapshot(&src_dir, WorktreeSlug::parse("strict-cow").unwrap());
    strict_reflink.copy_limits = Some(CopyLimits {
        require_reflink: true,
        ..CopyLimits::default()
    });
    match manager.add(strict_reflink).await {
        Ok(created) => {
            let MaterializedStrategy::ReflinkCopy { reflink_status, .. } = created.strategy else {
                panic!("expected ReflinkCopy strategy");
            };
            assert!(
                reflink_status.is_reflink(),
                "require_reflink must never silently downgrade"
            );
        }
        Err(WorktreeError::ReflinkUnavailable { .. }) => {
            // Expected on non-CoW filesystems (ext4, tmpfs, NTFS, cross-device).
        }
        Err(other) => panic!("unexpected error for require_reflink: {other}"),
    }

    // Attempting to write a captured patch artifact outside `worktree_root` must fail closed.
    let iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("escape-artifact").unwrap(),
            &src_dir,
        ))
        .await
        .unwrap();
    fs::write(iso.workspace_path.join("data.txt"), "changed\n").unwrap();

    let outside_artifact = src_tmp.path().join("escaped.patch");
    assert!(matches!(
        manager
            .capture_patch(
                &iso,
                CapturePatchOptions {
                    write_artifact_path: Some(outside_artifact.clone()),
                    ..CapturePatchOptions::default()
                },
            )
            .await,
        Err(WorktreeError::PathContainment(_))
    ));
    assert!(!outside_artifact.exists());

    manager.cleanup_isolated_run(&iso).await.unwrap();
}
