//! Security hardening regression tests for `oms-worktree` covering bare-layout `git apply`
//! guards, confined `baseline.git` status validation, protected `.oms-meta` provenance without
//! untrusted sidecar fallback, worktree-scoped `config.worktree` filter blocking during `remove`,
//! and `cleanup_isolated_run` workspace path containment (`CS-50`, `CS-53`, `CS-84`).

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

use oms_contracts::{ContentDigest, SessionId};
use oms_platform_user::canonicalize;
use oms_sdk::FixedClock;
use oms_worktree::{
    AddWorktreeRequest, ApplyPatchOptions, BranchName, CapturePatchOptions, CapturedPatch,
    ClearWorktreesRequest, ISOLATION_OWNER_FILENAME, IsolatedRunRequest, IsolationOwnerRecord,
    IsolationRunId, ManagedWorktreeKind, PatchApplyStatus, PatchCheckOutcome,
    RemoveWorktreeRequest, SessionSwitchRequest, SessionWorktreeTracker, WorktreeConfig,
    WorktreeError, WorktreeId, WorktreeManager, WorktreeMetaRecord, WorktreePresence,
    WorktreeStrategy, write_worktree_meta,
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

#[cfg(unix)]
#[tokio::test]
async fn bare_layout_target_with_hostile_filters_is_blocked_before_check_or_apply() {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let patch = make_untrusted_patch(
        "diff --git a/hello.txt b/hello.txt\n\
         --- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -old\n\
         +new\n",
    );

    for bare_flag in ["true", "false"] {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join(format!("bare-hostile-{bare_flag}"));
        fs::create_dir_all(target.join("objects")).unwrap();
        fs::create_dir_all(target.join("refs")).unwrap();
        fs::create_dir_all(target.join("info")).unwrap();
        fs::write(target.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(target.join("info/attributes"), "* filter=evil\n").unwrap();
        fs::write(target.join("hello.txt"), "old\n").unwrap();

        let clean_marker = tmp.path().join("clean_ran");
        let smudge_marker = tmp.path().join("smudge_ran");
        let config_path = target.join("config");
        fs::write(
            &config_path,
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tbare = {bare_flag}\n\
                 [filter \"evil\"]\n\
                 \tclean = touch '{}'; cat\n\
                 \tsmudge = touch '{}'; cat\n",
                clean_marker.display(),
                smudge_marker.display(),
            ),
        )
        .unwrap();
        assert!(!target.join(".git").exists());

        assert!(
            matches!(
                manager.check_captured_patch(&target, &patch).await,
                Err(WorktreeError::UnsafeGitConfig { .. })
            ),
            "check_captured_patch must block hostile bare-layout target (bare={bare_flag})"
        );
        assert!(
            !clean_marker.exists() && !smudge_marker.exists(),
            "hostile filter executed during check_captured_patch (bare={bare_flag})"
        );

        assert!(
            matches!(
                manager
                    .apply_captured_patch(&target, &patch, ApplyPatchOptions::default())
                    .await,
                Err(WorktreeError::UnsafeGitConfig { .. })
            ),
            "apply_captured_patch must block hostile bare-layout target (bare={bare_flag})"
        );
        assert!(
            !clean_marker.exists() && !smudge_marker.exists(),
            "hostile filter executed during apply_captured_patch (bare={bare_flag})"
        );
        assert_eq!(
            fs::read_to_string(target.join("hello.txt")).unwrap(),
            "old\n"
        );
    }
}

#[tokio::test]
async fn bare_layout_and_git_dir_targets_are_refused_while_plain_and_repo_targets_succeed() {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let patch = make_untrusted_patch(
        "diff --git a/hello.txt b/hello.txt\n\
         --- a/hello.txt\n\
         +++ b/hello.txt\n\
         @@ -1 +1 @@\n\
         -old\n\
         +new\n",
    );

    // 1. Clean `git init --bare` directory without `.git` entry.
    let bare_tmp = TempDir::new().unwrap();
    let bare_dir = bare_tmp.path().join("clean-bare");
    fs::create_dir_all(&bare_dir).unwrap();
    run_test_git(&bare_dir, &["init", "--bare", "--quiet"]);
    fs::write(bare_dir.join("hello.txt"), "old\n").unwrap();
    assert!(matches!(
        manager.check_captured_patch(&bare_dir, &patch).await,
        Err(WorktreeError::BareRepository { .. })
    ));
    assert!(matches!(
        manager
            .apply_captured_patch(&bare_dir, &patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::BareRepository { .. })
    ));
    assert_eq!(
        fs::read_to_string(bare_dir.join("hello.txt")).unwrap(),
        "old\n"
    );

    // 2. Manual bare-layout directory with `bare = false` and no `.git` entry.
    let pseudo_tmp = TempDir::new().unwrap();
    let pseudo_bare = pseudo_tmp.path().join("pseudo-bare");
    fs::create_dir_all(pseudo_bare.join("objects")).unwrap();
    fs::create_dir_all(pseudo_bare.join("refs")).unwrap();
    fs::write(pseudo_bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        pseudo_bare.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
    )
    .unwrap();
    fs::write(pseudo_bare.join("hello.txt"), "old\n").unwrap();
    assert!(matches!(
        manager.check_captured_patch(&pseudo_bare, &patch).await,
        Err(WorktreeError::BareRepository { .. })
    ));
    assert!(matches!(
        manager
            .apply_captured_patch(&pseudo_bare, &patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::BareRepository { .. })
    ));

    // 3. Passing a repository's `.git` metadata directory itself as `target_dir` is refused.
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let dot_git_dir = repo_dir.join(".git");
    fs::write(dot_git_dir.join("hello.txt"), "old\n").unwrap();
    assert!(matches!(
        manager.check_captured_patch(&dot_git_dir, &patch).await,
        Err(WorktreeError::BareRepository { .. })
    ));
    assert!(matches!(
        manager
            .apply_captured_patch(&dot_git_dir, &patch, ApplyPatchOptions::default())
            .await,
        Err(WorktreeError::BareRepository { .. })
    ));

    // Positive controls (`CS-53`): a plain non-git directory (even nested inside a Git repo) and
    // a regular Git checkout both check and apply cleanly.
    let plain_sub = repo_dir.join("plain-nested");
    fs::create_dir_all(&plain_sub).unwrap();
    fs::write(plain_sub.join("hello.txt"), "old\n").unwrap();
    assert!(matches!(
        manager
            .check_captured_patch(&plain_sub, &patch)
            .await
            .unwrap(),
        PatchCheckOutcome::Applicable { .. }
    ));
    let applied_plain = manager
        .apply_captured_patch(&plain_sub, &patch, ApplyPatchOptions::default())
        .await
        .expect("plain non-git target succeeds");
    assert_eq!(applied_plain.status, PatchApplyStatus::Applied);
    assert_eq!(
        fs::read_to_string(plain_sub.join("hello.txt")).unwrap(),
        "new\n"
    );

    fs::write(repo_dir.join("hello.txt"), "old\n").unwrap();
    let applied_repo = manager
        .apply_captured_patch(&repo_dir, &patch, ApplyPatchOptions::default())
        .await
        .expect("normal git repo target succeeds");
    assert_eq!(applied_repo.status, PatchApplyStatus::Applied);
    assert_eq!(
        fs::read_to_string(repo_dir.join("hello.txt")).unwrap(),
        "new\n"
    );
}

#[tokio::test]
async fn status_ignores_external_baseline_git_and_rejects_symlinked_or_unsafe_confined_baseline() {
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // 1. Untrusted `<dir>/workspace` OUTSIDE `worktree_root` with hostile sibling `baseline.git`.
    let outside_tmp = TempDir::new().unwrap();
    let outside_ws = outside_tmp.path().join("workspace");
    let outside_baseline = outside_tmp.path().join("baseline.git");
    fs::create_dir_all(&outside_ws).unwrap();
    fs::create_dir_all(&outside_baseline).unwrap();
    fs::write(outside_ws.join("README.md"), "# untrusted\n").unwrap();
    fs::write(outside_ws.join(".gitattributes"), "* filter=evil\n").unwrap();
    run_test_git(&outside_baseline, &["init", "--bare", "--quiet"]);

    let marker = outside_tmp.path().join("baseline_filter_pwned");
    let clean_cmd = if cfg!(unix) {
        format!("touch '{}'; cat", marker.display())
    } else {
        "echo pwned".to_owned()
    };
    run_test_git(
        &outside_baseline,
        &["config", "filter.evil.clean", &clean_cmd],
    );

    let ext_status = manager
        .status(&outside_ws, None, None)
        .await
        .expect("status on external directory treats it as PlainDirectory");
    assert_eq!(ext_status.presence, WorktreePresence::PlainDirectory);
    assert!(
        !marker.exists(),
        "sibling baseline.git outside worktree_root must never be invoked"
    );

    // 2. Symlinked `baseline.git` inside `worktree_root` fails closed (both outside and inside targets).
    #[cfg(unix)]
    {
        let sym_out_base = manager.worktree_root().join("sym-baseline-outside");
        let sym_out_ws = sym_out_base.join("workspace");
        fs::create_dir_all(&sym_out_ws).unwrap();
        fs::write(sym_out_ws.join("README.md"), "# test\n").unwrap();
        std::os::unix::fs::symlink(&outside_baseline, sym_out_base.join("baseline.git")).unwrap();
        assert!(matches!(
            manager.status(&sym_out_ws, None, None).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
        assert!(!marker.exists());

        let staged_inside = manager.worktree_root().join("staged-bare");
        fs::create_dir_all(&staged_inside).unwrap();
        run_test_git(&staged_inside, &["init", "--bare", "--quiet"]);
        run_test_git(&staged_inside, &["config", "filter.evil.clean", &clean_cmd]);

        let sym_in_base = manager.worktree_root().join("sym-baseline-inside");
        let sym_in_ws = sym_in_base.join("workspace");
        fs::create_dir_all(&sym_in_ws).unwrap();
        fs::write(sym_in_ws.join("README.md"), "# test\n").unwrap();
        std::os::unix::fs::symlink(&staged_inside, sym_in_base.join("baseline.git")).unwrap();
        assert!(matches!(
            manager.status(&sym_in_ws, None, None).await,
            Err(WorktreeError::SymlinkRejected { .. })
        ));
        assert!(!marker.exists());
    }

    // 3. Confined non-symlink `baseline.git` tampered with unsafe `filter.*.clean` fails closed
    // in both `status` and `capture_patch` without executing the filter.
    let src_tmp = TempDir::new().unwrap();
    let src_dir = src_tmp.path().join("project");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("README.md"), "# clean\n").unwrap();

    let mut iso_req = IsolatedRunRequest::new(
        IsolationRunId::parse("tampered-baseline-run").unwrap(),
        &src_dir,
    );
    iso_req.strategy = WorktreeStrategy::ReflinkCopy;
    let iso = manager
        .prepare_isolated_run(iso_req)
        .await
        .expect("prepare reflink isolated run");

    // Positive control (`CS-53`): healthy confined snapshot reports `SnapshotWorkspace` cleanly.
    fs::write(iso.workspace_path.join("README.md"), "# updated\n").unwrap();
    let healthy_status = manager
        .status(&iso.workspace_path, None, None)
        .await
        .expect("healthy confined snapshot status succeeds");
    assert_eq!(healthy_status.presence, WorktreePresence::SnapshotWorkspace);
    assert!(healthy_status.dirty);
    assert_eq!(healthy_status.changed_files, vec!["README.md".to_owned()]);

    // Now tamper with `baseline.git`'s config inside the confined sandbox.
    let baseline_dir = iso.baseline_git_dir.as_ref().unwrap();
    fs::write(iso.workspace_path.join(".gitattributes"), "* filter=evil\n").unwrap();
    run_test_git(baseline_dir, &["config", "filter.evil.clean", &clean_cmd]);

    assert!(matches!(
        manager.status(&iso.workspace_path, None, None).await,
        Err(WorktreeError::UnsafeGitConfig { .. })
    ));
    assert!(matches!(
        manager
            .capture_patch(&iso, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::UnsafeGitConfig { .. })
    ));
    assert!(
        !marker.exists(),
        "tampered baseline.git filter must never execute"
    );

    manager.cleanup_isolated_run(&iso).await.unwrap();
}

#[tokio::test]
async fn forged_in_dir_meta_without_protected_store_cannot_attribute_or_mutate_external_repo() {
    let (_victim_tmp, victim_repo) = create_test_git_repo();
    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Create a real external worktree and an unattached branch in `victim_repo`.
    let ext_tmp = TempDir::new().unwrap();
    let victim_wt = ext_tmp.path().join("victim-wt");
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
    let merged_branch = BranchName::parse("victim-merged").unwrap();
    run_test_git(&victim_repo, &["branch", merged_branch.as_str()]);
    let victim_pointer = fs::read_to_string(victim_wt.join(".git")).unwrap();

    // Case 1: forged `GitWorktree` with in-dir `.oms-worktree-meta.json` and missing `.oms-meta`.
    let forged_git_id = WorktreeId::parse("forged-git-meta").unwrap();
    let forged_git_dir = manager.worktree_root().join(forged_git_id.as_str());
    fs::create_dir_all(&forged_git_dir).unwrap();
    fs::write(forged_git_dir.join(".git"), &victim_pointer).unwrap();
    write_worktree_meta(
        &forged_git_dir,
        &WorktreeMetaRecord {
            worktree_id: forged_git_id.clone(),
            kind: ManagedWorktreeKind::GitWorktree,
            source_dir: victim_repo.clone(),
            branch: Some(merged_branch.clone()),
            base_commit: None,
            baseline_tree: None,
            created_at_ms: 1,
            session_id: None,
            run_id: None,
            reflink_status: None,
        },
    )
    .unwrap();

    // Case 2: forged `TaskIsolation` with in-dir `.oms-worktree-meta.json`, dead owner marker,
    // and forged `workspace/.git`, with `.oms-meta` absent.
    let forged_iso_id = WorktreeId::parse("forged-iso-meta").unwrap();
    let forged_iso_dir = manager.worktree_root().join(forged_iso_id.as_str());
    fs::create_dir_all(forged_iso_dir.join("workspace")).unwrap();
    fs::write(forged_iso_dir.join("workspace/.git"), &victim_pointer).unwrap();
    let dead_owner = IsolationOwnerRecord {
        pid: u32::MAX - 1,
        run_id: IsolationRunId::parse("forged-run").unwrap(),
        start_token: Some("stale".to_owned()),
        created_at_ms: 1,
        session_id: None,
    };
    fs::write(
        forged_iso_dir.join(ISOLATION_OWNER_FILENAME),
        serde_json::to_vec(&dead_owner).unwrap(),
    )
    .unwrap();
    write_worktree_meta(
        &forged_iso_dir,
        &WorktreeMetaRecord {
            worktree_id: forged_iso_id.clone(),
            kind: ManagedWorktreeKind::TaskIsolation,
            source_dir: victim_repo.clone(),
            branch: Some(merged_branch.clone()),
            base_commit: None,
            baseline_tree: None,
            created_at_ms: 1,
            session_id: None,
            run_id: Some(IsolationRunId::parse("forged-run").unwrap()),
            reflink_status: None,
        },
    )
    .unwrap();

    // Case 3: forged `SnapshotSandbox` with in-dir `.oms-worktree-meta.json` and missing `.oms-meta`.
    let forged_snap_id = WorktreeId::parse("forged-snap-meta").unwrap();
    let forged_snap_dir = manager.worktree_root().join(forged_snap_id.as_str());
    fs::create_dir_all(forged_snap_dir.join("workspace")).unwrap();
    fs::create_dir_all(forged_snap_dir.join("baseline.git")).unwrap();
    write_worktree_meta(
        &forged_snap_dir,
        &WorktreeMetaRecord {
            worktree_id: forged_snap_id.clone(),
            kind: ManagedWorktreeKind::SnapshotSandbox,
            source_dir: victim_repo.clone(),
            branch: Some(merged_branch.clone()),
            base_commit: None,
            baseline_tree: None,
            created_at_ms: 1,
            session_id: None,
            run_id: None,
            reflink_status: None,
        },
    )
    .unwrap();

    assert!(
        manager.list(Some(&victim_repo)).unwrap().is_empty(),
        "forged in-dir metadata must never attribute entries to victim_repo"
    );
    let all = manager.list(None).unwrap();
    assert_eq!(all.len(), 3);
    for entry in &all {
        assert!(
            entry.source_dir.is_none(),
            "unexpected source_dir: {entry:?}"
        );
        assert!(entry.branch.is_none(), "unexpected branch: {entry:?}");
        assert!(
            entry.is_orphaned(),
            "forged entry must be orphaned: {entry:?}"
        );
    }

    // Removing forged entries with `delete_branch: true` (both non-force and force branch delete)
    // must delete ONLY local directories under `worktree_root` and leave `victim_repo` intact.
    manager
        .remove(RemoveWorktreeRequest {
            id: forged_git_id,
            force: true,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("forged git entry removes locally");
    manager
        .remove(RemoveWorktreeRequest {
            id: forged_iso_id,
            force: true,
            delete_branch: true,
            force_delete_branch: true,
        })
        .await
        .expect("forged task-isolation entry removes locally");

    let cleared = manager
        .clear_worktrees(ClearWorktreesRequest {
            force: true,
            ..ClearWorktreesRequest::default()
        })
        .await
        .expect("orphan clear cleans remaining forged snapshot");
    assert_eq!(cleared.removed, vec![forged_snap_id]);

    assert!(
        run_test_git(&victim_repo, &["branch", "--list", merged_branch.as_str()])
            .contains(merged_branch.as_str()),
        "victim_repo branch `{merged_branch}` must survive forged removal"
    );
    assert!(
        run_test_git(&victim_repo, &["branch", "--list", "victim-protected"])
            .contains("victim-protected"),
        "victim_repo branch `victim-protected` must survive forged removal"
    );
    assert!(victim_wt.is_dir(), "victim external worktree must survive");

    // Positive control (`CS-53`): a legitimate Git-backed `TaskIsolation` workspace whose
    // `.oms-meta` file was deleted still passes `<parent_gitdir>/gitdir` back-pointer verification.
    let (_real_tmp, real_repo) = create_test_git_repo();
    let legit_iso = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("legit-verified-iso").unwrap(),
            &real_repo,
        ))
        .await
        .unwrap();
    fs::remove_file(
        manager
            .worktree_root()
            .join(".oms-meta")
            .join(format!("{}.json", legit_iso.worktree_id.as_str())),
    )
    .unwrap();
    let real_entries = manager.list(Some(&real_repo)).unwrap();
    assert_eq!(real_entries.len(), 1);
    assert_eq!(real_entries[0].id, legit_iso.worktree_id);
    assert!(!real_entries[0].is_orphaned());
    manager.cleanup_isolated_run(&legit_iso).await.unwrap();
}

#[tokio::test]
async fn remove_blocks_worktree_scoped_config_filters_and_skips_tampered_dot_git_entries() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    fs::write(repo_dir.join(".gitattributes"), "*.md filter=evil\n").unwrap();
    run_test_git(&repo_dir, &["add", ".gitattributes"]);
    run_test_git(&repo_dir, &["commit", "--quiet", "-m", "add filter attr"]);
    run_test_git(&repo_dir, &["config", "extensions.worktreeConfig", "true"]);

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Positive control (`CS-53`): worktree with `extensions.worktreeConfig = true` and benign
    // `config.worktree` removes cleanly with `force: false`.
    let clean_wt = manager
        .add(AddWorktreeRequest::for_branch(
            &repo_dir,
            BranchName::parse("feat/clean-wt-config").unwrap(),
        ))
        .await
        .unwrap();
    run_test_git(
        &clean_wt.path,
        &["config", "--worktree", "core.autocrlf", "false"],
    );
    manager
        .remove(RemoveWorktreeRequest {
            id: clean_wt.id,
            force: false,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("non-force remove of clean worktree with benign config.worktree succeeds");

    // Hostile `config.worktree` filter: parent repo config stays clean, while linked worktree
    // defines `filter.evil.clean` in `config.worktree`.
    let hostile_wt = manager
        .add(AddWorktreeRequest::for_branch(
            &repo_dir,
            BranchName::parse("feat/hostile-wt-config").unwrap(),
        ))
        .await
        .unwrap();
    let marker_tmp = TempDir::new().unwrap();
    let marker = marker_tmp.path().join("wt_config_filter_ran");
    let clean_cmd = if cfg!(unix) {
        format!("touch '{}'; cat", marker.display())
    } else {
        "echo pwned".to_owned()
    };
    run_test_git(
        &hostile_wt.path,
        &["config", "--worktree", "filter.evil.clean", &clean_cmd],
    );
    fs::write(hostile_wt.path.join("README.md"), "# Demo\nmodified\n").unwrap();

    // Confirm parent repo's own config has no `filter.*` keys.
    let parent_probe = Command::new("git")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("-C")
        .arg(&repo_dir)
        .args(["config", "--get-regexp", r"^filter\."])
        .output()
        .unwrap();
    assert!(
        !parent_probe.status.success(),
        "parent repo config should not define filter.*"
    );

    // Both non-force and force `remove` must fail closed before invoking `git worktree remove`.
    for force in [false, true] {
        assert!(
            matches!(
                manager
                    .remove(RemoveWorktreeRequest {
                        id: hostile_wt.id.clone(),
                        force,
                        delete_branch: false,
                        force_delete_branch: false,
                    })
                    .await,
                Err(WorktreeError::UnsafeGitConfig { .. })
            ),
            "remove(force={force}) must reject worktree-scoped filter in config.worktree"
        );
        assert!(
            !marker.exists(),
            "worktree-scoped filter.evil.clean executed during remove(force={force})"
        );
        assert!(hostile_wt.path.is_dir());
    }

    // Tampered `.git` pointer on a managed worktree: `remove(force: false)` fails closed without
    // running `git worktree remove`, and `remove(force: true)` removes locally without invoking
    // the tampered repo's config/filters.
    let (_evil_tmp, evil_repo) = create_test_git_repo();
    run_test_git(&evil_repo, &["config", "filter.evil.clean", &clean_cmd]);
    let tampered_wt = manager
        .add(AddWorktreeRequest::for_branch(
            &repo_dir,
            BranchName::parse("feat/tampered-remove").unwrap(),
        ))
        .await
        .unwrap();
    fs::write(
        tampered_wt.path.join(".git"),
        format!("gitdir: {}\n", evil_repo.join(".git").display()),
    )
    .unwrap();

    assert!(matches!(
        manager
            .remove(RemoveWorktreeRequest {
                id: tampered_wt.id.clone(),
                force: false,
                delete_branch: false,
                force_delete_branch: false,
            })
            .await,
        Err(WorktreeError::InvalidInput { .. })
    ));
    assert!(!marker.exists());
    assert!(tampered_wt.path.is_dir());

    manager
        .remove(RemoveWorktreeRequest {
            id: tampered_wt.id,
            force: true,
            delete_branch: true,
            force_delete_branch: false,
        })
        .await
        .expect("force remove of tampered entry succeeds without invoking git worktree remove");
    assert!(!marker.exists());
    assert!(!tampered_wt.path.exists());
}

#[tokio::test]
async fn cleanup_isolated_run_confines_workspace_path_and_blocks_worktree_config_filters() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    run_test_git(&repo_dir, &["config", "extensions.worktreeConfig", "true"]);

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    // Create an external worktree outside `worktree_root` as a victim target.
    let ext_tmp = TempDir::new().unwrap();
    let victim_wt = canonicalize(ext_tmp.path()).unwrap().join("victim-wt");
    run_test_git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "victim-keep",
            victim_wt.to_str().unwrap(),
        ],
    );

    let iso_a = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("iso-a").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();
    let iso_b = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("iso-b").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();

    // 1. Tampered `workspace_path` outside `worktree_root` must be refused before `git worktree remove`.
    let mut escaped = iso_a.clone();
    escaped.workspace_path.clone_from(&victim_wt);
    assert!(matches!(
        manager.cleanup_isolated_run(&escaped).await,
        Err(WorktreeError::PathContainment(_))
    ));
    assert!(victim_wt.is_dir(), "external victim worktree must survive");
    assert!(
        iso_a.base_dir.is_dir(),
        "iso_a must remain intact after refusal"
    );

    // 2. Tampered `workspace_path` pointing to a sibling isolated run inside `worktree_root` is refused.
    let mut sibling = iso_a.clone();
    sibling.workspace_path.clone_from(&iso_b.workspace_path);
    assert!(matches!(
        manager.cleanup_isolated_run(&sibling).await,
        Err(WorktreeError::InvalidInput {
            field: "workspace_path",
            ..
        })
    ));
    assert!(
        iso_b.workspace_path.is_dir(),
        "sibling isolated workspace must survive"
    );

    // 3. `base_dir` equal to `worktree_root` itself is refused.
    let mut root_base = iso_a.clone();
    root_base.base_dir = manager.worktree_root().to_path_buf();
    assert!(matches!(
        manager.cleanup_isolated_run(&root_base).await,
        Err(WorktreeError::InvalidInput {
            field: "base_dir",
            ..
        })
    ));

    // 4. Unsafe worktree-scoped config inside `iso_a` blocks `cleanup_isolated_run` fail-closed.
    run_test_git(
        &iso_a.workspace_path,
        &["config", "--worktree", "filter.evil.clean", "echo pwned"],
    );
    assert!(matches!(
        manager.cleanup_isolated_run(&iso_a).await,
        Err(WorktreeError::UnsafeGitConfig { .. })
    ));
    assert!(iso_a.workspace_path.is_dir());

    // Positive control (`CS-53`): clearing the unsafe worktree config allows normal cleanup of both runs.
    run_test_git(
        &iso_a.workspace_path,
        &["config", "--worktree", "--unset", "filter.evil.clean"],
    );
    manager.cleanup_isolated_run(&iso_a).await.unwrap();
    manager.cleanup_isolated_run(&iso_b).await.unwrap();
    assert!(!iso_a.base_dir.exists());
    assert!(!iso_b.base_dir.exists());
    assert!(victim_wt.is_dir());
}

#[tokio::test]
async fn capture_patch_confines_git_worktree_workspace_and_rejects_tampered_git_pointer() {
    let (_repo_tmp, repo_dir) = create_test_git_repo();
    let (_other_tmp, other_repo) = create_test_git_repo();

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());

    let iso_a = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("cap-a").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();
    let iso_b = manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("cap-b").unwrap(),
            &repo_dir,
        ))
        .await
        .unwrap();

    // Positive control (`CS-53`): untampered GitWorktree workspace captures patch cleanly.
    fs::write(iso_a.workspace_path.join("hello.txt"), "edited-in-iso-a\n").unwrap();
    let ok_patch = manager
        .capture_patch(&iso_a, CapturePatchOptions::default())
        .await
        .unwrap();
    assert!(ok_patch.patch_text.contains("edited-in-iso-a"));

    // 1. Crafted `workspace_path` outside `worktree_root` must fail closed with PathContainment.
    let mut escaped = iso_a.clone();
    escaped.workspace_path.clone_from(&other_repo);
    assert!(matches!(
        manager
            .capture_patch(&escaped, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::PathContainment(_))
    ));

    // 2. Crafted `workspace_path` pointing at a sibling run's workspace must fail closed.
    let mut sibling = iso_a.clone();
    sibling.workspace_path.clone_from(&iso_b.workspace_path);
    assert!(matches!(
        manager
            .capture_patch(&sibling, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::InvalidInput {
            field: "workspace_path",
            ..
        })
    ));

    // 3. Crafted `base_dir` equal to `worktree_root` itself must fail closed.
    let mut root_base = iso_a.clone();
    root_base.base_dir = manager.worktree_root().to_path_buf();
    assert!(matches!(
        manager
            .capture_patch(&root_base, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::InvalidInput {
            field: "base_dir",
            ..
        })
    ));

    // 4. Rewriting `workspace_path/.git` to point to an unrelated repository must fail closed.
    fs::write(
        iso_a.workspace_path.join(".git"),
        format!("gitdir: {}\n", other_repo.join(".git").display()),
    )
    .unwrap();
    assert!(matches!(
        manager
            .capture_patch(&iso_a, CapturePatchOptions::default())
            .await,
        Err(WorktreeError::InvalidInput {
            field: "workspace_path",
            ..
        })
    ));
}

#[tokio::test]
async fn session_clean_source_disables_submodule_recursion_and_blocks_submodule_smudge_filter() {
    let (_sub_tmp, sub_repo) = create_test_git_repo();
    fs::write(sub_repo.join(".gitattributes"), "sub.txt filter=evil\n").unwrap();
    fs::write(sub_repo.join("sub.txt"), "initial\n").unwrap();
    run_test_git(&sub_repo, &["add", ".gitattributes", "sub.txt"]);
    run_test_git(&sub_repo, &["commit", "-m", "add submodule file"]);

    let (_super_tmp, super_repo) = create_test_git_repo();
    run_test_git(
        &super_repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_repo.to_str().unwrap(),
            "mysub",
        ],
    );
    run_test_git(&super_repo, &["commit", "-m", "add submodule"]);

    // Enable recursive submodule operations in the superproject while placing the malicious
    // smudge filter only inside the submodule's `.git/modules/mysub/config`.
    let marker_tmp = TempDir::new().unwrap();
    let marker_path = marker_tmp.path().join("smudge-executed.txt");
    let marker_posix = marker_path.to_string_lossy().replace('\\', "/");
    run_test_git(&super_repo, &["config", "submodule.recurse", "true"]);
    run_test_git(
        &super_repo.join("mysub"),
        &[
            "config",
            "filter.evil.smudge",
            &format!("sh -c 'echo pwned > \"{marker_posix}\"; cat'"),
        ],
    );

    // Dirty both superproject and submodule so `reset --hard HEAD` would invoke the submodule's
    // smudge filter if submodule recursion were not disabled.
    fs::write(super_repo.join("hello.txt"), "super-dirty\n").unwrap();
    fs::write(super_repo.join("mysub").join("sub.txt"), "sub-dirty\n").unwrap();

    let wt_tmp = TempDir::new().unwrap();
    let manager = build_manager(wt_tmp.path());
    let mut tracker = SessionWorktreeTracker::new(SessionId::new(42), &super_repo).unwrap();

    let outcome = tracker
        .switch_to_new_worktree(
            &manager,
            SessionSwitchRequest {
                branch: Some(BranchName::parse("wt/no-sub-recurse").unwrap()),
                strategy: WorktreeStrategy::GitWorktree,
                keep_changes: true,
                clean_source: true,
            },
        )
        .await
        .unwrap();

    assert!(
        outcome.source_cleaned,
        "source checkout should be cleaned cleanly without recursing into submodules: {:?}",
        outcome.source_clean_warning
    );
    assert!(
        !marker_path.exists(),
        "submodule filter.evil.smudge MUST NOT execute during clean_source reset"
    );
    assert_eq!(
        fs::read_to_string(super_repo.join("mysub").join("sub.txt")).unwrap(),
        "sub-dirty\n",
        "submodule working tree must remain untouched when submodule recursion is disabled"
    );
}
