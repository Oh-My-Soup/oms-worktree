# oms-worktree

Opt-in managed Git worktree and CoW/reflink workspace isolation engine for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Capabilities

- **Managed Git Worktree Lifecycle (`WorktreeManager`)**:
  - `add`, `list`, `remove`, `clear_worktrees`, and `status` strictly confined under a single `worktree_root` enforced by `oms-platform-fs-safe::WorkspaceBoundary`.
  - `clear_worktrees` works on one repository and keeps every worktree that has uncommitted changes or commits without a branch, that cannot be checked, or that a running task uses, unless `force` is set.
  - Bare repositories with linked worktrees are supported under any directory name.
  - Deterministic path disambiguation (`-2`, `-3`, ...), orphan classification (missing parent repository, malformed `.git` pointer, dead task-isolation owner PID/start-token, empty/stray dirs), and optional `keep_changes` carry-over.
- **CoW / Reflink / Snapshot Workspace Isolation (`WorktreeStrategy`)**:
  - `WorktreeStrategy::GitWorktree` — linked Git worktrees for non-bare repositories with commits.
  - `WorktreeStrategy::ReflinkCopy` — bounded, symlink-safe copy-on-write / reflink / snapshot workspace copy (works for both non-git directories and Git repositories without modifying the parent repo's worktree list or refs), probing OS CoW support (`KernelReflink`) and transparently falling back to bounded portable data copy (`StandardCopy`) unless `require_reflink` is set.
  - `WorktreeStrategy::Auto` — selects `GitWorktree` for non-bare Git checkouts with commits and automatically falls back to `ReflinkCopy` for non-git or unborn workspaces.
- **Subagent `isolated: true` Runner Helpers**:
  - `prepare_isolated_run` — writes a process ownership marker before materializing the sandbox and captures the exact starting baseline tree OID (including carried WIP so captured deltas contain only the subagent's own edits).
  - `capture_patch` — captures tracked, staged, committed, added, and deleted edits as a SHA-256-verified unified diff (`CapturedPatch`) using a temporary `GIT_INDEX_FILE` (never mutating real Git indexes).
  - `capture_branch` — synthesizes commits onto a validated branch (`refs/heads/<branch>`) in the target Git repository via temporary index + `git commit-tree` + atomic `git update-ref` without touching the target repo's working tree.
  - `check_captured_patch` & `apply_captured_patch` — validates digest, byte limits, `.git` write protection, symlink-mode guards, and `WorkspaceBoundary` containment, then runs a mandatory `git apply --check` dry-run (with optional reverse idempotence detection) before applying under a per-repository async lock.
- **Live Session `/wt` Switching State (`SessionWorktreeTracker` & `WorktreeCommand`)**:
  - Instance-scoped session relocation between `primary_cwd` and session-owned worktrees (never mutates process-global `current_dir`), deterministic `wt/YYYYMMDD-HHMMSS` branch generation via `oms_sdk::Clock`, `/wt` command parsing, and fingerprint-guarded exit policies (`Keep`, `RemoveClean`, `Force`, `Prompt`).

## RFC-0001 / RFC-0002 Security Model

- **`#![forbid(unsafe_code)]`**: Pure safe Rust across every module (`CS-15`, `CS-64`).
- **Flag-Injection & Traversal Defense**: Typed wrappers (`WorktreeId`, `WorktreeSlug`, `BranchName`, `GitRef`, `IsolationRunId`, `CommitSha`) fail closed on leading `-` (git flag injection), `..`, `\`, NUL/control bytes, and Windows reserved device names (`CS-27`, `CS-34`).
- **Hostile-Repository Subprocess Isolation**: Every `git` invocation runs through `oms-confinement::spawn_clean_env` with a cleared environment (no ambient API keys or tokens), disabled repository hooks (`core.hooksPath=/dev/null` or `?:/none` on Windows), disabled `core.fsmonitor`, `--no-ext-diff` + `--no-textconv` on every diff, fail-closed detection blocking repo-scoped `filter.*`, `merge.*.driver`, `hook.*.command`, and LFS programs, `GIT_ALLOW_PROTOCOL=none`, bounded timeouts and output limits (`CS-37`), and automatic credential redaction (including space- and tab-separated auth headers) in error diagnostics (`CS-54`, `CS-55`, `R19`).
- **User Config Applies**: The user's global and system Git config stays active in repositories (line endings, LFS filters, ignore file). Only the private stores of snapshot sandboxes ignore it, because they record exact bytes. LFS uses only objects that are already present locally.
- **Secret Hygiene & Symlink Isolation in Snapshots**: `ReflinkCopy` excludes `.git` (including short-name aliases via `is_git_dir_name`) and `.env` / `.env.*` secret files (while keeping `.env.example`, `.env.sample`, `.env.template`) by default, and rejects absolute symlinks, root-escaping relative symlinks, and symlinks resolving to excluded `.git` / `.env` targets.
- **Patch Injection Guards**: `apply_captured_patch` refuses tampered digests, absolute or `..` paths, non-canonical `-p1` prefixes, hunk-body smuggling (strict hunk line-count & binary-stanza tracking), writes targeting `.git` metadata (case-insensitively and including `GIT~1` short-name aliases), and octal symlink-mode patches (`(mode & 0o170000) == 0o120000` across mode and `index` headers) by default before invoking `git apply -p1 --check`.

## Development

Requires Rust `1.100.1` with `oms-contracts` and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
