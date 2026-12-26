//! Unified diff header, octal mode, hunk line-count, binary patch, and path validation.

use std::collections::BTreeSet;

use oms_contracts::RelativeResourcePath;

use super::paths::{parse_diff_git_paths, strip_diff_prefix, unquote_git_path};
use crate::{
    error::WorktreeError, patch::MAX_PATCH_TOUCHED_FILES, sanitize::validate_patch_relative_path,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitHeaderState {
    old_path: String,
    new_path: String,
    saw_minus: bool,
    minus_is_dev_null: bool,
    saw_plus: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatchParseState {
    ExpectDiffGit,
    GitHeader(GitHeaderState),
    AfterHunk { allow_trailing_no_newline: bool },
    InHunk { old_rem: usize, new_rem: usize },
    InBinaryPatchExpectMethod { stanzas_seen: u8 },
    InBinaryPatchData { stanzas_seen: u8 },
    InBinaryPatchAfterStanza { stanzas_seen: u8 },
}

/// Extract and validate every touched path from Git unified diff headers.
///
/// Requires every file section to start with a `diff --git` header (rejecting headerless
/// traditional sections where `git apply`'s `find_name_traditional()` strips space-separated
/// timestamps) and verifies that `---`, `+++`, `rename`, and `copy` paths match the active
/// `diff --git` header.
pub(super) fn extract_and_validate_patch_paths(
    patch_text: &str,
    allow_symlink_patches: bool,
) -> Result<Vec<RelativeResourcePath>, WorktreeError> {
    if patch_text.bytes().any(|byte| byte == 0) {
        return Err(WorktreeError::InvalidPatch {
            reason: "patch payload must not contain NUL bytes".to_owned(),
        });
    }

    let mut paths = BTreeSet::new();
    let mut state = PatchParseState::ExpectDiffGit;
    let mut saw_header = false;

    for raw_line in patch_text.lines() {
        let line = raw_line.trim_end_matches('\r');

        state = match state {
            PatchParseState::InHunk { old_rem, new_rem } => {
                let (next_old, next_new) = consume_hunk_line(line, old_rem, new_rem)?;
                if next_old == 0 && next_new == 0 {
                    PatchParseState::AfterHunk {
                        allow_trailing_no_newline: true,
                    }
                } else {
                    PatchParseState::InHunk {
                        old_rem: next_old,
                        new_rem: next_new,
                    }
                }
            }
            PatchParseState::InBinaryPatchExpectMethod { stanzas_seen } => {
                validate_binary_patch_method(line)?;
                PatchParseState::InBinaryPatchData {
                    stanzas_seen: stanzas_seen.saturating_add(1),
                }
            }
            PatchParseState::InBinaryPatchData { stanzas_seen } => {
                if line.is_empty() {
                    if stanzas_seen < 2 {
                        PatchParseState::InBinaryPatchAfterStanza { stanzas_seen }
                    } else {
                        PatchParseState::ExpectDiffGit
                    }
                } else {
                    validate_git_base85_line(line)?;
                    PatchParseState::InBinaryPatchData { stanzas_seen }
                }
            }
            PatchParseState::InBinaryPatchAfterStanza { stanzas_seen } => {
                if is_binary_patch_method_line(line) {
                    validate_binary_patch_method(line)?;
                    PatchParseState::InBinaryPatchData {
                        stanzas_seen: stanzas_seen.saturating_add(1),
                    }
                } else if line.is_empty() {
                    PatchParseState::ExpectDiffGit
                } else if let Some(rest) = line.strip_prefix("diff --git ") {
                    saw_header = true;
                    start_diff_git_section(rest, &mut paths)?
                } else {
                    reject_combined_or_unexpected(
                        line,
                        "unexpected line after `GIT binary patch`; new sections require a `diff --git` header",
                    )?
                }
            }
            PatchParseState::ExpectDiffGit => {
                if line.is_empty() {
                    PatchParseState::ExpectDiffGit
                } else if let Some(rest) = line.strip_prefix("diff --git ") {
                    saw_header = true;
                    start_diff_git_section(rest, &mut paths)?
                } else {
                    reject_combined_or_unexpected(
                        line,
                        "patch sections must begin with a `diff --git` header",
                    )?
                }
            }
            PatchParseState::AfterHunk {
                allow_trailing_no_newline,
            } => {
                if allow_trailing_no_newline && line.starts_with('\\') {
                    PatchParseState::AfterHunk {
                        allow_trailing_no_newline: false,
                    }
                } else if line.is_empty() {
                    PatchParseState::ExpectDiffGit
                } else if line.starts_with("@@") {
                    parse_hunk_transition(line)?
                } else if let Some(rest) = line.strip_prefix("diff --git ") {
                    saw_header = true;
                    start_diff_git_section(rest, &mut paths)?
                } else {
                    reject_combined_or_unexpected(
                        line,
                        "unexpected line after unified diff hunk; new sections require a `diff --git` header",
                    )?
                }
            }
            PatchParseState::GitHeader(header) => {
                if let Some(rest) = line.strip_prefix("diff --git ") {
                    if header.saw_minus {
                        return Err(WorktreeError::InvalidPatch {
                            reason: "truncated diff header missing `+++` line or hunk body"
                                .to_owned(),
                        });
                    }
                    saw_header = true;
                    start_diff_git_section(rest, &mut paths)?
                } else {
                    advance_git_header(header, line, allow_symlink_patches)?
                }
            }
        };
    }

    match state {
        PatchParseState::InHunk { .. } => {
            return Err(WorktreeError::InvalidPatch {
                reason: "truncated unified diff hunk body".to_owned(),
            });
        }
        PatchParseState::InBinaryPatchExpectMethod { .. } => {
            return Err(WorktreeError::InvalidPatch {
                reason: "truncated `GIT binary patch` section".to_owned(),
            });
        }
        PatchParseState::GitHeader(GitHeaderState {
            saw_minus: true, ..
        }) => {
            return Err(WorktreeError::InvalidPatch {
                reason: "truncated diff header missing `+++` line or hunk body".to_owned(),
            });
        }
        PatchParseState::ExpectDiffGit
        | PatchParseState::GitHeader(GitHeaderState {
            saw_minus: false, ..
        })
        | PatchParseState::AfterHunk { .. }
        | PatchParseState::InBinaryPatchData { .. }
        | PatchParseState::InBinaryPatchAfterStanza { .. } => {}
    }

    if !saw_header || paths.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "non-empty patch contained no recognizable `diff --git` file headers"
                .to_owned(),
        });
    }

    Ok(paths.into_iter().collect())
}

fn advance_git_header(
    mut header: GitHeaderState,
    line: &str,
    allow_symlink_patches: bool,
) -> Result<PatchParseState, WorktreeError> {
    if is_combined_diff_header(line) {
        return Err(WorktreeError::InvalidPatch {
            reason: "combined diff headers are rejected".to_owned(),
        });
    }
    if !header.saw_minus && !header.saw_plus {
        if line == "GIT binary patch" {
            return Ok(PatchParseState::InBinaryPatchExpectMethod { stanzas_seen: 0 });
        }
        if let Some(mode_rest) = strip_keyword_ws(line, "new file mode")
            .or_else(|| strip_keyword_ws(line, "deleted file mode"))
            .or_else(|| strip_keyword_ws(line, "old mode"))
            .or_else(|| strip_keyword_ws(line, "new mode"))
        {
            validate_patch_mode(mode_rest, allow_symlink_patches)?;
            return Ok(PatchParseState::GitHeader(header));
        }
        if let Some(index_rest) = strip_keyword_ws(line, "index") {
            validate_index_header(index_rest, allow_symlink_patches)?;
            return Ok(PatchParseState::GitHeader(header));
        }
        if let Some(sim_rest) = strip_keyword_ws(line, "similarity index")
            .or_else(|| strip_keyword_ws(line, "dissimilarity index"))
        {
            validate_similarity_index(sim_rest)?;
            return Ok(PatchParseState::GitHeader(header));
        }
        if let Some(path_token) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("copy from "))
        {
            let unquoted = unquote_git_path(path_token)?;
            if unquoted != header.old_path {
                return Err(WorktreeError::InvalidPatch {
                    reason: format!(
                        "source rename/copy path `{unquoted}` does not match `diff --git` path `{}`",
                        header.old_path
                    ),
                });
            }
            return Ok(PatchParseState::GitHeader(header));
        }
        if let Some(path_token) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            let unquoted = unquote_git_path(path_token)?;
            if unquoted != header.new_path {
                return Err(WorktreeError::InvalidPatch {
                    reason: format!(
                        "destination rename/copy path `{unquoted}` does not match `diff --git` path `{}`",
                        header.new_path
                    ),
                });
            }
            return Ok(PatchParseState::GitHeader(header));
        }
        if let Some(path_token) = line.strip_prefix("--- ") {
            let stripped = strip_diff_prefix(path_token, "a/")?;
            if let Some(source_path) = &stripped {
                if source_path != &header.old_path {
                    return Err(WorktreeError::InvalidPatch {
                        reason: format!(
                            "`---` path `{source_path}` does not match `diff --git` source path `{}`",
                            header.old_path
                        ),
                    });
                }
            }
            header.saw_minus = true;
            header.minus_is_dev_null = stripped.is_none();
            return Ok(PatchParseState::GitHeader(header));
        }
        return Err(WorktreeError::InvalidPatch {
            reason: "unexpected line inside `diff --git` header".to_owned(),
        });
    }
    if header.saw_minus && !header.saw_plus {
        let Some(path_token) = line.strip_prefix("+++ ") else {
            return Err(WorktreeError::InvalidPatch {
                reason: "expected `+++` header immediately after `---` header".to_owned(),
            });
        };
        let stripped = strip_diff_prefix(path_token, "b/")?;
        if let Some(dest_path) = &stripped {
            if dest_path != &header.new_path {
                return Err(WorktreeError::InvalidPatch {
                    reason: format!(
                        "`+++` path `{dest_path}` does not match `diff --git` destination path `{}`",
                        header.new_path
                    ),
                });
            }
        } else if header.minus_is_dev_null {
            return Err(WorktreeError::InvalidPatch {
                reason: "patch header cannot map `/dev/null` to `/dev/null`".to_owned(),
            });
        }
        header.saw_plus = true;
        return Ok(PatchParseState::GitHeader(header));
    }
    if line.starts_with("@@") {
        parse_hunk_transition(line)
    } else {
        Err(WorktreeError::InvalidPatch {
            reason: "expected `@@` hunk header immediately after `+++` header".to_owned(),
        })
    }
}

fn start_diff_git_section(
    rest: &str,
    paths: &mut BTreeSet<RelativeResourcePath>,
) -> Result<PatchParseState, WorktreeError> {
    let (left, right) = parse_diff_git_paths(rest)?;
    insert_validated_path(paths, &left)?;
    insert_validated_path(paths, &right)?;
    Ok(PatchParseState::GitHeader(GitHeaderState {
        old_path: left,
        new_path: right,
        saw_minus: false,
        minus_is_dev_null: false,
        saw_plus: false,
    }))
}

fn parse_hunk_transition(line: &str) -> Result<PatchParseState, WorktreeError> {
    let (old_count, new_count) = parse_hunk_header_counts(line)?;
    if old_count == 0 && new_count == 0 {
        Ok(PatchParseState::AfterHunk {
            allow_trailing_no_newline: false,
        })
    } else {
        Ok(PatchParseState::InHunk {
            old_rem: old_count,
            new_rem: new_count,
        })
    }
}

fn is_combined_diff_header(line: &str) -> bool {
    line.starts_with("diff --cc ")
        || line.starts_with("diff --combined ")
        || line.starts_with("@@@")
        || strip_keyword_ws(line, "mode").is_some()
}

fn reject_combined_or_unexpected(
    line: &str,
    default_reason: &str,
) -> Result<PatchParseState, WorktreeError> {
    if is_combined_diff_header(line) {
        Err(WorktreeError::InvalidPatch {
            reason: "combined diff headers are rejected".to_owned(),
        })
    } else {
        Err(WorktreeError::InvalidPatch {
            reason: default_reason.to_owned(),
        })
    }
}

fn validate_similarity_index(rest: &str) -> Result<(), WorktreeError> {
    let trimmed = rest.trim();
    let Some(pct) = trimmed.strip_suffix('%') else {
        return Err(WorktreeError::InvalidPatch {
            reason: format!("malformed similarity index `{trimmed}`"),
        });
    };
    let value: u8 = pct.parse().map_err(|_| WorktreeError::InvalidPatch {
        reason: format!("invalid similarity percentage `{trimmed}`"),
    })?;
    if value > 100 {
        return Err(WorktreeError::InvalidPatch {
            reason: format!("out-of-range similarity percentage `{trimmed}`"),
        });
    }
    Ok(())
}

fn strip_keyword_ws<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?;
    let first = rest.as_bytes().first().copied()?;
    if first.is_ascii_whitespace() {
        Some(rest)
    } else {
        None
    }
}

fn validate_patch_mode(raw_mode: &str, allow_symlink_patches: bool) -> Result<(), WorktreeError> {
    let trimmed = raw_mode.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return Err(WorktreeError::InvalidPatch {
            reason: format!("invalid octal file mode `{trimmed}` in patch header"),
        });
    }
    let mode = u64::from_str_radix(trimmed, 8).map_err(|_| WorktreeError::InvalidPatch {
        reason: format!("out-of-range octal file mode `{trimmed}` in patch header"),
    })?;
    if !allow_symlink_patches && (mode & 0o170_000) == 0o120_000 {
        return Err(WorktreeError::InvalidPatch {
            reason: "patches creating, deleting, or modifying symlinks (mode 120000) are rejected"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_index_header(rest: &str, allow_symlink_patches: bool) -> Result<(), WorktreeError> {
    let mut parts = rest.split_ascii_whitespace();
    let Some(range) = parts.next() else {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `index` header missing object range".to_owned(),
        });
    };
    let Some((old_oid, new_oid)) = range.split_once("..") else {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `index` header range".to_owned(),
        });
    };
    if old_oid.is_empty()
        || new_oid.is_empty()
        || !old_oid.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !new_oid.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `index` header object IDs".to_owned(),
        });
    }
    if let Some(mode_token) = parts.next() {
        validate_patch_mode(mode_token, allow_symlink_patches)?;
    }
    if parts.next().is_some() {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `index` header with extra trailing tokens".to_owned(),
        });
    }
    Ok(())
}

fn parse_hunk_header_counts(line: &str) -> Result<(usize, usize), WorktreeError> {
    let after_open = line
        .strip_prefix("@@ ")
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("malformed hunk header `{line}`"),
        })?;
    let (range_part, _context) =
        after_open
            .split_once(" @@")
            .ok_or_else(|| WorktreeError::InvalidPatch {
                reason: format!("malformed hunk header `{line}` missing closing `@@`"),
            })?;
    let mut parts = range_part.split(' ');
    let old_part = parts.next().ok_or_else(|| WorktreeError::InvalidPatch {
        reason: format!("malformed hunk header `{line}` missing old range"),
    })?;
    let new_part = parts.next().ok_or_else(|| WorktreeError::InvalidPatch {
        reason: format!("malformed hunk header `{line}` missing new range"),
    })?;
    if parts.next().is_some() {
        return Err(WorktreeError::InvalidPatch {
            reason: format!("malformed hunk header `{line}` has extra range tokens"),
        });
    }
    let old_count = parse_hunk_range_count(old_part, '-')?;
    let new_count = parse_hunk_range_count(new_part, '+')?;
    Ok((old_count, new_count))
}

fn parse_hunk_range_count(spec: &str, prefix: char) -> Result<usize, WorktreeError> {
    let body = spec
        .strip_prefix(prefix)
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("malformed hunk range `{spec}`"),
        })?;
    let (start_str, count_opt) = match body.split_once(',') {
        Some((start, count)) => (start, Some(count)),
        None => (body, None),
    };
    if start_str.is_empty() || !start_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(WorktreeError::InvalidPatch {
            reason: format!("invalid hunk start line in `{spec}`"),
        });
    }
    let _start: usize = start_str.parse().map_err(|_| WorktreeError::InvalidPatch {
        reason: format!("out-of-range hunk start line in `{spec}`"),
    })?;
    match count_opt {
        None => Ok(1),
        Some(count_str) => {
            if count_str.is_empty() || !count_str.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(WorktreeError::InvalidPatch {
                    reason: format!("invalid hunk line count in `{spec}`"),
                });
            }
            count_str.parse().map_err(|_| WorktreeError::InvalidPatch {
                reason: format!("out-of-range hunk line count in `{spec}`"),
            })
        }
    }
}

fn consume_hunk_line(
    line: &str,
    old_rem: usize,
    new_rem: usize,
) -> Result<(usize, usize), WorktreeError> {
    match line.as_bytes().first().copied() {
        None | Some(b' ') => {
            let next_old = old_rem
                .checked_sub(1)
                .ok_or_else(|| WorktreeError::InvalidPatch {
                    reason: "unified diff hunk has extra context lines beyond old count".to_owned(),
                })?;
            let next_new = new_rem
                .checked_sub(1)
                .ok_or_else(|| WorktreeError::InvalidPatch {
                    reason: "unified diff hunk has extra context lines beyond new count".to_owned(),
                })?;
            Ok((next_old, next_new))
        }
        Some(b'-') => {
            let next_old = old_rem
                .checked_sub(1)
                .ok_or_else(|| WorktreeError::InvalidPatch {
                    reason: "unified diff hunk has extra deleted lines beyond old count".to_owned(),
                })?;
            Ok((next_old, new_rem))
        }
        Some(b'+') => {
            let next_new = new_rem
                .checked_sub(1)
                .ok_or_else(|| WorktreeError::InvalidPatch {
                    reason: "unified diff hunk has extra added lines beyond new count".to_owned(),
                })?;
            Ok((old_rem, next_new))
        }
        Some(b'\\') => Ok((old_rem, new_rem)),
        Some(_) => Err(WorktreeError::InvalidPatch {
            reason: "unexpected line inside unified diff hunk body".to_owned(),
        }),
    }
}

fn is_binary_patch_method_line(line: &str) -> bool {
    line.starts_with("literal ") || line.starts_with("delta ")
}

fn validate_binary_patch_method(line: &str) -> Result<(), WorktreeError> {
    let size_str = line
        .strip_prefix("literal ")
        .or_else(|| line.strip_prefix("delta "))
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: "malformed `GIT binary patch` method line".to_owned(),
        })?;
    if size_str.is_empty() || !size_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `GIT binary patch` byte length".to_owned(),
        });
    }
    Ok(())
}

fn validate_git_base85_line(line: &str) -> Result<(), WorktreeError> {
    let bytes = line.as_bytes();
    let Some(first) = bytes.first().copied() else {
        return Err(WorktreeError::InvalidPatch {
            reason: "empty base85 line in `GIT binary patch`".to_owned(),
        });
    };
    if !first.is_ascii_alphabetic() {
        return Err(WorktreeError::InvalidPatch {
            reason: "invalid length prefix in `GIT binary patch` line".to_owned(),
        });
    }
    let valid_alphabet = bytes.iter().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b'-'
                    | b';'
                    | b'<'
                    | b'='
                    | b'>'
                    | b'?'
                    | b'@'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    });
    if !valid_alphabet {
        return Err(WorktreeError::InvalidPatch {
            reason: "invalid base85 character in `GIT binary patch` line".to_owned(),
        });
    }
    Ok(())
}

fn insert_validated_path(
    set: &mut BTreeSet<RelativeResourcePath>,
    raw: &str,
) -> Result<(), WorktreeError> {
    let validated = validate_patch_relative_path(raw)?;
    if !set.contains(&validated) && set.len() >= MAX_PATCH_TOUCHED_FILES {
        return Err(WorktreeError::LimitExceeded {
            resource: "patch touched files",
            actual: u64::try_from(set.len().saturating_add(1)).unwrap_or(u64::MAX),
            limit: u64::try_from(MAX_PATCH_TOUCHED_FILES).unwrap_or(u64::MAX),
        });
    }
    set.insert(validated);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_patch_targeting_dot_git_traversal_or_symlink_mode() {
        let dot_git_patch = "\
diff --git a/.git/config b/.git/config
--- a/.git/config
+++ b/.git/config
@@ -1 +1 @@
-a
+b
";
        assert!(extract_and_validate_patch_paths(dot_git_patch, false).is_err());

        let traversal_patch = "\
diff --git a/../escape.txt b/../escape.txt
--- a/../escape.txt
+++ b/../escape.txt
@@ -1 +1 @@
-a
+b
";
        assert!(extract_and_validate_patch_paths(traversal_patch, false).is_err());

        let symlink_patch = "\
diff --git a/evil_link b/evil_link
new file mode 120000
--- /dev/null
+++ b/evil_link
@@ -0,0 +1 @@
+/etc/passwd
";
        assert!(extract_and_validate_patch_paths(symlink_patch, false).is_err());
        assert!(extract_and_validate_patch_paths(symlink_patch, true).is_ok());

        for bypass_mode in [
            "new file mode 120777",
            "new file mode 0120000",
            "new file mode 120644",
            "new file mode 120000 ",
            "new file mode  120000",
            "new file mode\t120000",
            "new file mode 10120000",
            "new file mode +120000",
            "old mode 120755",
            "new mode 0120000",
            "deleted file mode 120000 ",
            "index 8d14cbf..3594e94 120000",
            "index 8d14cbf..3594e94 0120777",
        ] {
            let patch = format!(
                "diff --git a/link b/link\n{bypass_mode}\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+/etc/passwd\n"
            );
            assert!(
                extract_and_validate_patch_paths(&patch, false).is_err(),
                "symlink bypass accepted: `{bypass_mode}`"
            );
        }
    }

    #[test]
    fn rejects_headerless_traditional_sections_and_mismatched_diff_headers() {
        let headerless_after_hunk = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-hello
+world
--- /dev/null
+++ b/SMUGGLED.txt
@@ -0,0 +1 @@
+extra
";
        assert!(extract_and_validate_patch_paths(headerless_after_hunk, false).is_err());

        let valid_multi_git = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-hello
+world
diff --git a/SMUGGLED.txt b/SMUGGLED.txt
new file mode 100644
--- /dev/null
+++ b/SMUGGLED.txt
@@ -0,0 +1 @@
+extra
";
        let extracted = extract_and_validate_patch_paths(valid_multi_git, false).unwrap();
        let names: Vec<&str> = extracted.iter().map(RelativeResourcePath::as_str).collect();
        assert_eq!(names, vec!["SMUGGLED.txt", "a.txt"]);

        let smuggled_after_no_nl = "\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-hello
\\ No newline at end of file
+world
\\ No newline at end of file
--- /dev/null
+++ b/.git/config
@@ -0,0 +1 @@
+evil
";
        assert!(extract_and_validate_patch_paths(smuggled_after_no_nl, false).is_err());

        for bad_patch in [
            "--- /dev/null\n+++ x/secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ b/README.md 2026-01-01\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ b/NUL 2026-01-01\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ b/.g\u{200d}it 2026-01-01\n@@ -0,0 +1 @@\n+hi\n",
            "--- a/ext-link 2026-01-01\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/other.txt\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/a.txt b/a.txt\n--- a/a.txt 2026-01-01\n+++ b/a.txt 2026-01-01\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/a.txt b/a.txt\n\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/a.txt b/a.txt\nrandom line\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt   \n@@ -1 +1 @@\n-a\n+b\n",
        ] {
            assert!(
                extract_and_validate_patch_paths(bad_patch, false).is_err(),
                "hostile or mismatched patch accepted: `{bad_patch}`"
            );
        }
    }

    #[test]
    fn decodes_utf8_and_octal_quoted_paths_while_blocking_obfuscated_git_dir() {
        let literal_utf8 = "\
diff --git a/café.txt b/café.txt
new file mode 100644
--- /dev/null
+++ b/café.txt
@@ -0,0 +1 @@
+bonjour
";
        let extracted = extract_and_validate_patch_paths(literal_utf8, false).unwrap();
        assert_eq!(extracted[0].as_str(), "café.txt");

        let quoted_utf8 = "\
diff --git \"a/caf\\303\\251.txt\" \"b/caf\\303\\251.txt\"
new file mode 100644
--- /dev/null
+++ \"b/caf\\303\\251.txt\"
@@ -0,0 +1 @@
+bonjour
";
        let extracted_quoted = extract_and_validate_patch_paths(quoted_utf8, false).unwrap();
        assert_eq!(extracted_quoted[0].as_str(), "café.txt");

        let obfuscated_git = "\
diff --git \"a/\\056git/config\" \"b/\\056git/config\"
--- \"a/\\056git/config\"
+++ \"b/\\056git/config\"
@@ -1 +1 @@
-a
+b
";
        assert!(extract_and_validate_patch_paths(obfuscated_git, false).is_err());
    }

    #[test]
    fn validates_git_binary_patch_and_catches_smuggling_after_binary_stanzas() {
        let binary_patch = "\
diff --git a/bin.dat b/bin.dat
index 21e79a931284f9bc4b648b8b3402a5174d9617d1..1133c465c460369e8562831cb283def02d78da8a 100644
GIT binary patch
literal 10
RcmZQzWMVGQFUm<#1ON#l0#E<|

literal 9
QcmZQzWMa-p&B@6J00vkB8vp<R

";
        let extracted = extract_and_validate_patch_paths(binary_patch, false).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].as_str(), "bin.dat");

        let smuggled_after_binary =
            format!("{binary_patch}--- /dev/null\n+++ b/GIT~1/config\n@@ -0,0 +1 @@\n+evil\n");
        assert!(extract_and_validate_patch_paths(&smuggled_after_binary, false).is_err());
    }
}
