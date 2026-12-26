//! Tests on real repositories: clearing worktrees never loses work, bare repositories and moved
//! ones are recognized, removal leaves other worktrees alone, and checkouts follow the configured
//! line endings.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test helpers"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use oms_platform_user::canonicalize;
use oms_worktree::{
    AddWorktreeRequest, BranchName, ClearWorktreesReport, ClearWorktreesRequest,
    IsolatedRunRequest, IsolationRunId, ManagedWorktree, RemoveWorktreeRequest,
    WorktreeCheckoutMode, WorktreeConfig, WorktreeError, WorktreeManager, WorktreeSlug,
};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A directory with repositories in it and a separate root for managed worktrees.
struct Fixture {
    dir: TempDir,
    manager: WorktreeManager,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let manager =
            WorktreeManager::new(WorktreeConfig::new(dir.path().join("worktrees"))).unwrap();
        Self { dir, manager }
    }

    fn path(&self, name: &str) -> PathBuf {
        canonicalize(self.dir.path()).unwrap().join(name)
    }

    fn repo(&self, name: &str) -> PathBuf {
        let repo = self.path(name);
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        git(&repo, &["config", "core.autocrlf", "false"]);
        fs::write(repo.join("a.txt"), "one\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "initial"]);
        repo
    }

    async fn add(&self, source: &Path, branch: &str) -> ManagedWorktree {
        self.manager
            .add(AddWorktreeRequest::for_branch(
                source,
                BranchName::parse(branch).unwrap(),
            ))
            .await
            .unwrap()
    }

    /// Runs `request` dry and for real, and checks that both agree.
    async fn clear(&self, request: ClearWorktreesRequest) -> ClearWorktreesReport {
        let preview = self
            .manager
            .clear_worktrees(ClearWorktreesRequest {
                dry_run: true,
                ..request.clone()
            })
            .await
            .unwrap();
        let report = self.manager.clear_worktrees(request).await.unwrap();
        assert_eq!(preview.would_remove, report.removed);
        assert_eq!(preview.protected, report.protected);
        assert_eq!(report.failed.len(), 0, "{:?}", report.failed);
        report
    }
}

fn everything_of(source: &Path) -> ClearWorktreesRequest {
    ClearWorktreesRequest {
        source_dir: Some(source.to_path_buf()),
        include_live: true,
        ..ClearWorktreesRequest::default()
    }
}

#[tokio::test]
async fn clear_keeps_worktrees_with_work_in_them_unless_forced() {
    let fixture = Fixture::new();
    let repo = fixture.repo("repo");
    let clean = fixture.add(&repo, "clean").await;
    let committed = fixture.add(&repo, "committed").await;
    let modified = fixture.add(&repo, "modified").await;
    let untracked = fixture.add(&repo, "untracked").await;
    let detached = fixture.add(&repo, "detached").await;
    fs::write(modified.path.join("a.txt"), "two\n").unwrap();
    fs::write(untracked.path.join("new.txt"), "new\n").unwrap();
    git(&detached.path, &["switch", "-q", "--detach"]);
    // Different messages, because equal commits would be one object that the branch contains.
    for (worktree, message) in [(&committed, "work"), (&detached, "detached work")] {
        fs::write(worktree.path.join("a.txt"), "two\n").unwrap();
        git(&worktree.path, &["commit", "-q", "-a", "-m", message]);
    }

    let report = fixture.clear(everything_of(&repo)).await;

    assert_eq!(report.removed, [clean.id, committed.id]);
    let protected: Vec<_> = report
        .protected
        .iter()
        .map(|entry| (entry.id.clone(), entry.reason.as_str()))
        .collect();
    assert_eq!(
        protected,
        [
            (
                detached.id.clone(),
                "it has commits that no branch contains"
            ),
            (
                modified.id.clone(),
                "it has uncommitted changes in 1 file(s)"
            ),
            (
                untracked.id.clone(),
                "it has uncommitted changes in 1 file(s)"
            ),
        ]
    );
    assert_eq!(
        fs::read_to_string(modified.path.join("a.txt")).unwrap(),
        "two\n"
    );
    // The commit of the removed worktree is still on its branch.
    assert_eq!(
        git(&repo, &["log", "-1", "--format=%s", "committed"]),
        "work"
    );

    let forced = fixture
        .clear(ClearWorktreesRequest {
            force: true,
            ..everything_of(&repo)
        })
        .await;
    assert_eq!(forced.removed, [detached.id, modified.id, untracked.id]);
    assert_eq!(git(&repo, &["worktree", "list"]).lines().count(), 1);
}

#[tokio::test]
async fn clear_checks_snapshots_and_spares_running_tasks() {
    let fixture = Fixture::new();
    let source = fixture.path("plain");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.txt"), "one\r\n").unwrap();
    let mut snapshots = Vec::new();
    for slug in ["clean", "modified"] {
        let request = AddWorktreeRequest::for_snapshot(&source, WorktreeSlug::parse(slug).unwrap());
        snapshots.push(fixture.manager.add(request).await.unwrap());
    }
    fs::write(snapshots[1].path.join("a.txt"), "two\r\n").unwrap();
    let task = fixture
        .manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("running").unwrap(),
            &source,
        ))
        .await
        .unwrap();

    let report = fixture.clear(everything_of(&source)).await;

    assert_eq!(report.removed, std::slice::from_ref(&snapshots[0].id));
    let protected: Vec<_> = report.protected.iter().map(|entry| &entry.id).collect();
    assert_eq!(protected, [&task.worktree_id, &snapshots[1].id]);
}

#[tokio::test]
async fn worktrees_of_a_bare_repository_are_live() {
    let fixture = Fixture::new();
    let origin = fixture.repo("origin");
    let bare = fixture.path("project/.bare");
    git(
        &origin,
        &["clone", "-q", "--bare", ".", bare.to_str().unwrap()],
    );
    let main = fixture.path("project/main");
    git(
        &bare,
        &["worktree", "add", "-q", main.to_str().unwrap(), "main"],
    );
    let created = fixture.add(&main, "feature").await;
    fs::write(created.path.join("a.txt"), "two\n").unwrap();

    // The whole repository is meant, whichever checkout names it.
    for checkout in [&main, &created.path, &bare] {
        let entries = fixture.manager.list(Some(checkout)).unwrap();
        assert_eq!(entries.len(), 1, "{}", checkout.display());
        assert_eq!(entries[0].orphan_reason, None);
    }
    let orphans_only = ClearWorktreesRequest {
        source_dir: Some(main.clone()),
        ..ClearWorktreesRequest::default()
    };
    let report = fixture.clear(orphans_only).await;
    assert_eq!(report.kept, std::slice::from_ref(&created.id));
    assert_eq!(report.protected.len(), 0);

    // The checkout that it was created from can go away without orphaning it.
    git(
        &bare,
        &["worktree", "remove", "--force", main.to_str().unwrap()],
    );
    let entries = fixture.manager.list(Some(&bare)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].orphan_reason, None);

    git(&created.path, &["checkout", "-q", "a.txt"]);
    let report = fixture.clear(everything_of(&bare)).await;
    assert_eq!(report.removed, [created.id]);
    assert_eq!(git(&bare, &["worktree", "list"]).lines().count(), 1);
}

#[tokio::test]
async fn clear_never_reaches_another_or_a_moved_repository() {
    let fixture = Fixture::new();
    let repo = fixture.repo("repo");
    let other = fixture.repo("other");
    let other_worktree = fixture.add(&other, "theirs").await;
    let moved_worktree = fixture.add(&repo, "ours").await;
    let moved_repo = fixture.path("renamed");
    fs::rename(&repo, &moved_repo).unwrap();
    let stray = fixture.path("worktrees/stray");
    fs::create_dir_all(&stray).unwrap();
    fs::write(stray.join("notes.txt"), "notes\n").unwrap();

    let forced = ClearWorktreesRequest {
        force: true,
        ..everything_of(&moved_repo)
    };
    let unlimited = ClearWorktreesRequest {
        include_live: true,
        ..ClearWorktreesRequest::default()
    };
    for request in [forced, unlimited.clone()] {
        let report = fixture.clear(request).await;
        assert_eq!(report.removed.len(), 0, "{:?}", report.removed);
        assert_eq!(report.kept.len(), 3);
        assert_eq!(report.protected.len(), 1);
        assert_eq!(report.protected[0].id.as_str(), "stray");
    }
    assert!(other_worktree.path.join("a.txt").is_file());
    assert!(moved_worktree.path.join("a.txt").is_file());

    // Once Git knows the new place, the worktree belongs to the repository again.
    git(
        &moved_repo,
        &["worktree", "repair", moved_worktree.path.to_str().unwrap()],
    );
    let entries = fixture.manager.list(Some(&moved_repo)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].orphan_reason, None);

    let everything = fixture
        .clear(ClearWorktreesRequest {
            force: true,
            ..unlimited
        })
        .await;
    assert_eq!(everything.removed.len(), 3);
}

#[tokio::test]
async fn removing_a_worktree_keeps_the_record_of_a_missing_one() {
    let fixture = Fixture::new();
    let repo = fixture.repo("repo");
    let on_other_drive = fixture.path("drive");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            on_other_drive.to_str().unwrap(),
        ],
    );
    let disconnected = fixture.path("disconnected");
    fs::rename(&on_other_drive, &disconnected).unwrap();

    for (branch, force) in [("first", false), ("second", true)] {
        let created = fixture.add(&repo, branch).await;
        let mut request = RemoveWorktreeRequest::new(created.id);
        request.force = force;
        fixture.manager.remove(request).await.unwrap();
        assert!(!created.path.exists());
    }
    let task = fixture
        .manager
        .prepare_isolated_run(IsolatedRunRequest::new(
            IsolationRunId::parse("task").unwrap(),
            &repo,
        ))
        .await
        .unwrap();
    fixture.manager.cleanup_isolated_run(&task).await.unwrap();

    fs::rename(&disconnected, &on_other_drive).unwrap();
    assert_eq!(git(&on_other_drive, &["status", "--porcelain"]), "");
    assert_eq!(git(&repo, &["worktree", "list"]).lines().count(), 2);
}

#[tokio::test]
async fn failed_add_can_be_repeated() {
    let fixture = Fixture::new();
    let repo = fixture.repo("repo");
    let old_tip = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["branch", "existing"]);
    fs::write(repo.join("a.txt"), "two\n").unwrap();
    git(&repo, &["commit", "-q", "-a", "-m", "second"]);

    // Without this object the checkout fails after Git has created the branch.
    let blob = git(&repo, &["rev-parse", "HEAD:a.txt"]);
    let (directory, file) = blob.split_at(2);
    let object = repo.join(".git/objects").join(directory).join(file);
    let hidden = fixture.path("object");
    fs::rename(&object, &hidden).unwrap();

    let new_branch = AddWorktreeRequest::for_branch(&repo, BranchName::parse("new").unwrap());
    let mut reset_branch =
        AddWorktreeRequest::for_branch(&repo, BranchName::parse("existing").unwrap());
    reset_branch.checkout_mode = WorktreeCheckoutMode::CreateBranch {
        branch: BranchName::parse("existing").unwrap(),
        force_reset: true,
    };
    for request in [&new_branch, &reset_branch] {
        let failed = fixture.manager.add(request.clone()).await;
        assert!(matches!(
            failed,
            Err(WorktreeError::GitCommandFailed { .. })
        ));
    }

    assert_eq!(
        git(&repo, &["branch", "--format=%(refname:short)"]),
        "existing\nmain"
    );
    assert_eq!(git(&repo, &["rev-parse", "existing"]), old_tip);
    assert_eq!(git(&repo, &["worktree", "list"]).lines().count(), 1);
    assert_eq!(fixture.manager.list(None).unwrap().len(), 0);

    fs::rename(&hidden, &object).unwrap();
    for request in [new_branch, reset_branch] {
        fixture.manager.add(request).await.unwrap();
    }
}

#[tokio::test]
async fn checkouts_follow_the_configured_line_endings() {
    let fixture = Fixture::new();
    let repo = fixture.repo("repo");
    git(&repo, &["config", "core.autocrlf", "true"]);
    fs::write(repo.join("a.txt"), "one\r\n").unwrap();
    fs::write(repo.join("b.txt"), "one\r\ntwo\r\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "add b"]);

    let clean = fixture.add(&repo, "clean").await;
    assert_eq!(
        fs::read_to_string(clean.path.join("b.txt")).unwrap(),
        "one\r\ntwo\r\n"
    );

    fs::write(repo.join("b.txt"), "one\r\nchanged\r\n").unwrap();
    let mut request = AddWorktreeRequest::for_branch(&repo, BranchName::parse("carried").unwrap());
    request.keep_changes = true;
    let carried = fixture.manager.add(request).await.unwrap();
    assert_eq!(
        fs::read_to_string(carried.path.join("b.txt")).unwrap(),
        "one\r\nchanged\r\n"
    );
    let status = fixture
        .manager
        .status(&carried.path, None, None)
        .await
        .unwrap();
    assert_eq!(status.changed_files, ["b.txt"]);
}

#[tokio::test]
async fn repository_config_that_names_programs_is_refused() {
    let fixture = Fixture::new();
    for (index, key) in ["hook.evil.command", "lfs.customtransfer.evil.path"]
        .into_iter()
        .enumerate()
    {
        let repo = fixture.repo(&format!("repo-{index}"));
        git(&repo, &["config", key, "evil"]);
        let refused = fixture
            .manager
            .add(AddWorktreeRequest::for_branch(
                &repo,
                BranchName::parse("feature").unwrap(),
            ))
            .await;
        assert!(
            matches!(refused, Err(WorktreeError::UnsafeGitConfig { .. })),
            "{key} was accepted"
        );
    }
}
