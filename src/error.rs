//! Typed errors and secret-redacting diagnostics for `oms-worktree` (`CS-32`, `CS-54`, `CS-55`).

use std::{io, path::PathBuf};

use oms_contracts::ContractError;
use oms_platform_fs_safe::WorkspacePathError;
use thiserror::Error;

/// Placeholder replacing redacted credentials, tokens, or embedded URL userinfo in diagnostics.
pub const REDACTED_PLACEHOLDER: &str = "<redacted>";

/// Maximum UTF-8 bytes kept in error diagnostic snippets (`CS-37`).
pub const MAX_ERROR_DIAGNOSTIC_BYTES: usize = 4096;

/// Typed error surface for [`crate::WorktreeManager`] and session worktree operations (`CS-32`).
#[derive(Debug, Error)]
pub enum WorktreeError {
    /// A branch name, slug, ref, or identifier violated safety or git-flag sanitization rules.
    #[error("invalid {field}: {reason}")]
    InvalidInput {
        /// Name of the rejected field.
        field: &'static str,
        /// Human-readable validation reason (never echoes raw secrets).
        reason: String,
    },

    /// A path violated workspace/worktree root confinement or symlink safety checks.
    #[error("path containment error: {0}")]
    PathContainment(#[from] WorkspacePathError),

    /// A typed contract identifier or relative path failed validation.
    #[error("contract validation error: {0}")]
    Contract(#[from] ContractError),

    /// Requested path does not belong to a valid non-bare Git repository.
    #[error("not a valid git working tree: {}", path.display())]
    NotAGitRepository {
        /// Path that failed repository discovery.
        path: PathBuf,
    },

    /// Repository is a bare repository without a working tree.
    #[error("bare git repository has no working tree: {}", path.display())]
    BareRepository {
        /// Path of the bare repository.
        path: PathBuf,
    },

    /// Repository has no commits yet (`HEAD` is unborn).
    #[error("git repository has no commits yet: {}", path.display())]
    UnbornRepository {
        /// Path of the repository with an unborn `HEAD`.
        path: PathBuf,
    },

    /// Target branch already exists and overwrite was not explicitly enabled.
    #[error("branch `{branch}` already exists")]
    BranchAlreadyExists {
        /// Conflicting branch name.
        branch: String,
    },

    /// Managed worktree was not found under the confined worktree root.
    #[error("managed worktree not found: {identifier}")]
    WorktreeNotFound {
        /// Requested worktree identifier or path.
        identifier: String,
    },

    /// Could not allocate an unused disambiguated worktree directory within configured attempts.
    #[error("could not allocate an unused worktree path for `{slug}` after {attempts} attempts")]
    PathAllocationExhausted {
        /// Requested slug prefix.
        slug: String,
        /// Number of disambiguation attempts made.
        attempts: usize,
    },

    /// An isolation or copy limit was exceeded (`CS-37`).
    #[error("resource limit exceeded for {resource}: {actual} exceeds maximum {limit}")]
    LimitExceeded {
        /// Bounded resource description.
        resource: &'static str,
        /// Observed size or count.
        actual: u64,
        /// Configured ceiling.
        limit: u64,
    },

    /// Copy-on-write reflink was explicitly required, but the filesystem does not support it.
    #[error("copy-on-write reflink is unavailable: {reason}")]
    ReflinkUnavailable {
        /// Reason reported by the `CoW` probe.
        reason: String,
    },

    /// A symlink inside the copied workspace was rejected by policy or escaped the workspace root.
    #[error("symlink rejected at {}: {reason}", path.display())]
    SymlinkRejected {
        /// Path of the rejected symlink.
        path: PathBuf,
        /// Explanation of the refusal.
        reason: String,
    },

    /// Patch content failed structural, path-safety, or SHA-256 digest verification (`CS-34`).
    #[error("invalid or unsafe patch: {reason}")]
    InvalidPatch {
        /// Explanation of why the patch was rejected.
        reason: String,
    },

    /// `git apply --check` dry-run failed; the target tree was left untouched (`CS-34`).
    #[error("patch dry-run check failed: {stderr}")]
    PatchCheckFailed {
        /// Redacted git stderr explaining the conflict.
        stderr: String,
    },

    /// `git` executable could not be found outside the untrusted workspace.
    #[error("git executable not found outside workspace")]
    GitNotFound,

    /// A git subprocess timed out and its process tree was terminated (`CS-37`).
    #[error("git `{subcommand}` timed out after {timeout_ms} ms")]
    GitTimeout {
        /// Subcommand that exceeded the timeout.
        subcommand: String,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },

    /// A git subprocess exceeded the bounded output capture limit (`CS-37`).
    #[error("git `{subcommand}` output exceeded limit of {max_bytes} bytes")]
    GitOutputLimitExceeded {
        /// Subcommand whose stdout+stderr exceeded the cap.
        subcommand: String,
        /// Configured byte ceiling.
        max_bytes: usize,
    },

    /// A git subprocess exited with a non-zero status code.
    #[error("git `{subcommand}` failed (exit {exit_code:?}): {stderr}")]
    GitCommandFailed {
        /// Subcommand executed.
        subcommand: String,
        /// Exit status code if exited normally.
        exit_code: Option<i32>,
        /// Redacted and bounded stderr snippet.
        stderr: String,
    },

    /// Repository Git configuration defines executable filters or merge drivers (`CS-34`).
    #[error("unsafe git repository configuration in {}: {reason}", path.display())]
    UnsafeGitConfig {
        /// Path of the repository with unsafe configuration.
        path: PathBuf,
        /// Description of the blocked repository-scoped config setting.
        reason: String,
    },

    /// Managed worktree or snapshot sandbox has uncommitted changes and `force` was `false`.
    #[error(
        "worktree `{identifier}` has {changed_files} modified file(s); pass force=true to remove"
    )]
    DirtyWorktree {
        /// Identifier of the dirty worktree or snapshot sandbox.
        identifier: String,
        /// Number of modified files detected relative to baseline.
        changed_files: usize,
    },

    /// Arithmetic overflow on a counter, byte total, or epoch (`CS-36`).
    #[error("arithmetic overflow while computing {context}")]
    ArithmeticOverflow {
        /// Context where checked arithmetic overflowed.
        context: &'static str,
    },

    /// Filesystem or process I/O error.
    #[error("I/O error during {operation}: {source}")]
    Io {
        /// Operation being performed.
        operation: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },

    /// Metadata serialization or deserialization error.
    #[error("metadata error during {operation}: {reason}")]
    Metadata {
        /// Operation being performed.
        operation: &'static str,
        /// Redacted error detail.
        reason: String,
    },
}

/// Redact embedded URL credentials, bearer tokens, and secret key-value patterns from diagnostic
/// text, then truncate safely on a UTF-8 character boundary to [`MAX_ERROR_DIAGNOSTIC_BYTES`].
pub fn redact_sensitive_text(raw: &str) -> String {
    let url_redacted = redact_url_userinfo(raw);
    let token_redacted = redact_secret_tokens(&url_redacted);
    truncate_utf8_bytes(&token_redacted, MAX_ERROR_DIAGNOSTIC_BYTES)
}

/// Replace `scheme://userinfo@host` with `scheme://<redacted>@host`.
fn redact_url_userinfo(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut remaining = input;
    while let Some(scheme_pos) = remaining.find("://") {
        let Some(after_scheme_start) = scheme_pos.checked_add(3) else {
            break;
        };
        let Some(prefix) = remaining.get(..after_scheme_start) else {
            break;
        };
        let Some(rest) = remaining.get(after_scheme_start..) else {
            break;
        };
        output.push_str(prefix);

        let authority_end = rest
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '\'' | '"' | ')'))
            .unwrap_or(rest.len());
        let Some(authority) = rest.get(..authority_end) else {
            remaining = rest;
            continue;
        };
        if let Some(at_pos) = authority.rfind('@') {
            let Some(host_start) = at_pos.checked_add(1) else {
                output.push_str(authority);
                remaining = rest.get(authority_end..).unwrap_or("");
                continue;
            };
            output.push_str(REDACTED_PLACEHOLDER);
            output.push('@');
            if let Some(host) = authority.get(host_start..) {
                output.push_str(host);
            }
        } else {
            output.push_str(authority);
        }
        remaining = rest.get(authority_end..).unwrap_or("");
    }
    output.push_str(remaining);
    output
}

/// Redact bearer tokens, common API token prefixes, and sensitive `key=value` fragments.
fn redact_secret_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_was_auth_scheme = false;
    let mut chars = input.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if ch.is_whitespace() {
            let mut end = start;
            let mut saw_newline = false;
            while let Some(&(idx, ws)) = chars.peek() {
                if !ws.is_whitespace() {
                    break;
                }
                if ws == '\n' || ws == '\r' {
                    saw_newline = true;
                }
                end = idx.saturating_add(ws.len_utf8());
                let _consumed = chars.next();
            }
            if saw_newline {
                prev_was_auth_scheme = false;
            }
            if let Some(ws_slice) = input.get(start..end) {
                out.push_str(ws_slice);
            }
            continue;
        }

        let mut end = start;
        while let Some(&(idx, non_ws)) = chars.peek() {
            if non_ws.is_whitespace() {
                break;
            }
            end = idx.saturating_add(non_ws.len_utf8());
            let _consumed = chars.next();
        }
        let Some(word) = input.get(start..end) else {
            continue;
        };

        if prev_was_auth_scheme {
            out.push_str(REDACTED_PLACEHOLDER);
            prev_was_auth_scheme = false;
            continue;
        }
        if word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic") {
            out.push_str(word);
            prev_was_auth_scheme = true;
            continue;
        }
        prev_was_auth_scheme = false;

        if looks_like_prefixed_secret(word) {
            out.push_str(REDACTED_PLACEHOLDER);
        } else if let Some(redacted_kv) = redact_sensitive_kv(word) {
            out.push_str(&redacted_kv);
        } else {
            out.push_str(word);
        }
    }
    out
}

fn looks_like_prefixed_secret(token: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "ASIA",
    ];
    let trimmed =
        token.trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']'));
    trimmed.len() >= 12 && PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix))
}

fn redact_sensitive_kv(word: &str) -> Option<String> {
    let (key, val) = word.split_once('=')?;
    if val.is_empty() {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let sensitive = lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization");
    if sensitive {
        Some(format!("{key}={REDACTED_PLACEHOLDER}"))
    } else {
        None
    }
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    let mut truncated = text.get(..end).unwrap_or("").to_owned();
    truncated.push_str("...[truncated]");
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_url_userinfo_bearer_tokens_and_secret_kv_pairs() {
        let raw = "fatal: unable to access https://alice:supersecretpass@github.com/org/repo.git \
                   Authorization: Bearer tok_live_1234567890 api_key=my_secret_val ghp_0123456789abcdef";
        let redacted = redact_sensitive_text(raw);
        assert!(!redacted.contains("supersecretpass"), "{redacted}");
        assert!(!redacted.contains("tok_live_1234567890"), "{redacted}");
        assert!(!redacted.contains("my_secret_val"), "{redacted}");
        assert!(!redacted.contains("ghp_0123456789abcdef"), "{redacted}");
        assert!(
            redacted.contains("https://<redacted>@github.com/org/repo.git"),
            "{redacted}"
        );
        assert!(redacted.contains("Bearer <redacted>"), "{redacted}");
        assert!(redacted.contains("api_key=<redacted>"), "{redacted}");
    }

    #[test]
    fn redacts_tab_and_multi_whitespace_separated_bearer_and_basic_tokens() {
        let raw = "Authorization:\tBearer\ttok_tab_secret_98765\n\
                   Proxy-Authorization: Basic\tdXNlcjpwYXNzd29yZA==\r\n\
                   Authorization: Bearer   tok_multi_space\n\
                   Basic\nnext_line_not_secret";
        let redacted = redact_sensitive_text(raw);
        assert!(!redacted.contains("tok_tab_secret_98765"), "{redacted}");
        assert!(!redacted.contains("dXNlcjpwYXNzd29yZA=="), "{redacted}");
        assert!(!redacted.contains("tok_multi_space"), "{redacted}");
        assert!(redacted.contains("Bearer\t<redacted>"), "{redacted}");
        assert!(redacted.contains("Basic\t<redacted>"), "{redacted}");
        assert!(redacted.contains("Bearer   <redacted>"), "{redacted}");
        assert!(redacted.contains("next_line_not_secret"), "{redacted}");
    }

    #[test]
    fn truncates_multibyte_diagnostics_without_splitting_utf8_chars() {
        let input = "é".repeat(3000);
        let truncated = redact_sensitive_text(&input);
        assert!(truncated.ends_with("...[truncated]"));
        assert!(truncated.len() <= MAX_ERROR_DIAGNOSTIC_BYTES + "...[truncated]".len());
    }
}
