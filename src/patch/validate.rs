//! Unified diff header, octal mode, hunk line-count, binary patch, and path validation.

use std::collections::BTreeSet;

use oms_contracts::RelativeResourcePath;

use crate::{
    error::WorktreeError, patch::MAX_PATCH_TOUCHED_FILES, sanitize::validate_patch_relative_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchParseState {
    Header { allow_trailing_no_newline: bool },
    InHunk { old_rem: usize, new_rem: usize },
    InBinaryPatchExpectMethod { stanzas_seen: u8 },
    InBinaryPatchData { stanzas_seen: u8 },
    InBinaryPatchAfterStanza { stanzas_seen: u8 },
}

/// Extract and validate every touched path from unified diff headers.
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
    let mut state = PatchParseState::Header {
        allow_trailing_no_newline: false,
    };
    let mut saw_header = false;

    for raw_line in patch_text.lines() {
        let line = raw_line.trim_end_matches('\r');

        match state {
            PatchParseState::InHunk { old_rem, new_rem } => {
                let (next_old, next_new) = consume_hunk_line(line, old_rem, new_rem)?;
                state = if next_old == 0 && next_new == 0 {
                    PatchParseState::Header {
                        allow_trailing_no_newline: true,
                    }
                } else {
                    PatchParseState::InHunk {
                        old_rem: next_old,
                        new_rem: next_new,
                    }
                };
                continue;
            }
            PatchParseState::InBinaryPatchExpectMethod { stanzas_seen } => {
                validate_binary_patch_method(line)?;
                state = PatchParseState::InBinaryPatchData {
                    stanzas_seen: stanzas_seen.saturating_add(1),
                };
                continue;
            }
            PatchParseState::InBinaryPatchData { stanzas_seen } => {
                if line.is_empty() {
                    state = if stanzas_seen < 2 {
                        PatchParseState::InBinaryPatchAfterStanza { stanzas_seen }
                    } else {
                        PatchParseState::Header {
                            allow_trailing_no_newline: false,
                        }
                    };
                } else {
                    validate_git_base85_line(line)?;
                }
                continue;
            }
            PatchParseState::InBinaryPatchAfterStanza { stanzas_seen } => {
                if is_binary_patch_method_line(line) {
                    validate_binary_patch_method(line)?;
                    state = PatchParseState::InBinaryPatchData {
                        stanzas_seen: stanzas_seen.saturating_add(1),
                    };
                    continue;
                }
                state = PatchParseState::Header {
                    allow_trailing_no_newline: false,
                };
            }
            PatchParseState::Header {
                allow_trailing_no_newline,
            } => {
                if allow_trailing_no_newline && line.starts_with('\\') {
                    state = PatchParseState::Header {
                        allow_trailing_no_newline: false,
                    };
                    continue;
                }
                state = PatchParseState::Header {
                    allow_trailing_no_newline: false,
                };
            }
        }

        if line.is_empty() {
            continue;
        }
        if line.starts_with("diff --cc ")
            || line.starts_with("diff --combined ")
            || line.starts_with("@@@")
            || strip_keyword_ws(line, "mode").is_some()
        {
            return Err(WorktreeError::InvalidPatch {
                reason: "combined diff headers are rejected".to_owned(),
            });
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            saw_header = true;
            let (left, right) = parse_diff_git_paths(rest)?;
            insert_validated_path(&mut paths, &left)?;
            insert_validated_path(&mut paths, &right)?;
            continue;
        }
        if line == "GIT binary patch" {
            if !saw_header {
                return Err(WorktreeError::InvalidPatch {
                    reason: "`GIT binary patch` appeared before any file header".to_owned(),
                });
            }
            state = PatchParseState::InBinaryPatchExpectMethod { stanzas_seen: 0 };
            continue;
        }
        if line.starts_with("@@") {
            if !saw_header {
                return Err(WorktreeError::InvalidPatch {
                    reason: "hunk header appeared before any file header".to_owned(),
                });
            }
            let (old_count, new_count) = parse_hunk_header_counts(line)?;
            state = if old_count == 0 && new_count == 0 {
                PatchParseState::Header {
                    allow_trailing_no_newline: false,
                }
            } else {
                PatchParseState::InHunk {
                    old_rem: old_count,
                    new_rem: new_count,
                }
            };
            continue;
        }
        if let Some(mode_rest) = strip_keyword_ws(line, "new file mode")
            .or_else(|| strip_keyword_ws(line, "deleted file mode"))
            .or_else(|| strip_keyword_ws(line, "old mode"))
            .or_else(|| strip_keyword_ws(line, "new mode"))
        {
            validate_patch_mode(mode_rest, allow_symlink_patches)?;
            continue;
        }
        if let Some(index_rest) = strip_keyword_ws(line, "index") {
            validate_index_header(index_rest, allow_symlink_patches)?;
            continue;
        }

        if let Some(path_token) = line.strip_prefix("--- ") {
            saw_header = true;
            if let Some(stripped) = strip_diff_prefix(path_token, "a/")? {
                insert_validated_path(&mut paths, &stripped)?;
            }
        } else if let Some(path_token) = line.strip_prefix("+++ ") {
            saw_header = true;
            if let Some(stripped) = strip_diff_prefix(path_token, "b/")? {
                insert_validated_path(&mut paths, &stripped)?;
            }
        } else if let Some(path_token) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            saw_header = true;
            let unquoted = unquote_git_path(path_token.trim_start())?;
            insert_validated_path(&mut paths, &unquoted)?;
        }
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
        PatchParseState::Header { .. }
        | PatchParseState::InBinaryPatchData { .. }
        | PatchParseState::InBinaryPatchAfterStanza { .. } => {}
    }

    if !saw_header || paths.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "non-empty patch contained no recognizable unified diff file headers"
                .to_owned(),
        });
    }

    Ok(paths.into_iter().collect())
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
    if !range.contains("..") {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `index` header range".to_owned(),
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

fn strip_diff_prefix(
    raw_token: &str,
    expected_prefix: &str,
) -> Result<Option<String>, WorktreeError> {
    // Strip optional trailing tab timestamp on non-git unified diffs without stripping trailing
    // spaces from the filename itself (which `git apply` preserves verbatim).
    let token = raw_token
        .split('\t')
        .next()
        .unwrap_or(raw_token)
        .trim_start();
    if token == "/dev/null" {
        return Ok(None);
    }
    let unquoted = unquote_git_path(token)?;
    let stripped =
        unquoted
            .strip_prefix(expected_prefix)
            .ok_or_else(|| WorktreeError::InvalidPatch {
                reason: format!(
                    "diff header path `{unquoted}` missing required `{expected_prefix}` prefix"
                ),
            })?;
    Ok(Some(stripped.to_owned()))
}

fn parse_diff_git_paths(rest: &str) -> Result<(String, String), WorktreeError> {
    let (first_raw, remainder) = split_next_git_path_token(rest)?;
    let (second_raw, trailing) = split_next_git_path_token(remainder)?;
    if !trailing.trim().is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "malformed `diff --git` header with extra trailing tokens".to_owned(),
        });
    }
    let first = unquote_git_path(first_raw)?;
    let second = unquote_git_path(second_raw)?;
    let left = first
        .strip_prefix("a/")
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("`diff --git` source path `{first}` missing `a/` prefix"),
        })?
        .to_owned();
    let right = second
        .strip_prefix("b/")
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: format!("`diff --git` destination path `{second}` missing `b/` prefix"),
        })?
        .to_owned();
    Ok((left, right))
}

fn split_next_git_path_token(input: &str) -> Result<(&str, &str), WorktreeError> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Err(WorktreeError::InvalidPatch {
            reason: "unexpected end of `diff --git` header".to_owned(),
        });
    }
    if trimmed.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                let end = idx
                    .checked_add(1)
                    .ok_or(WorktreeError::ArithmeticOverflow {
                        context: "quoted path end index",
                    })?;
                let token = trimmed
                    .get(..end)
                    .ok_or_else(|| WorktreeError::InvalidPatch {
                        reason: "invalid quoted path boundary".to_owned(),
                    })?;
                let rest = trimmed.get(end..).unwrap_or("");
                return Ok((token, rest));
            }
        }
        return Err(WorktreeError::InvalidPatch {
            reason: "unterminated quoted path in `diff --git` header".to_owned(),
        });
    }
    if let Some(space_idx) = trimmed.find(" b/") {
        let token = trimmed.get(..space_idx).unwrap_or(trimmed);
        let rest = trimmed.get(space_idx..).unwrap_or("");
        Ok((token, rest))
    } else if let Some(space_idx) = trimmed.find(" \"b/") {
        let token = trimmed.get(..space_idx).unwrap_or(trimmed);
        let rest = trimmed.get(space_idx..).unwrap_or("");
        Ok((token, rest))
    } else {
        Ok((trimmed, ""))
    }
}

fn unquote_git_path(token: &str) -> Result<String, WorktreeError> {
    if !token.starts_with('"') {
        return Ok(token.to_owned());
    }
    let inner = token
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or_else(|| WorktreeError::InvalidPatch {
            reason: "malformed quoted path in diff header".to_owned(),
        })?;
    let mut out = Vec::with_capacity(inner.len());
    let mut bytes = inner.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match bytes.next() {
            Some(b'"') => out.push(b'"'),
            Some(b'\\') => out.push(b'\\'),
            Some(first @ b'0'..=b'3') => {
                let Some(second @ b'0'..=b'7') = bytes.next() else {
                    return Err(WorktreeError::InvalidPatch {
                        reason: "truncated or invalid octal escape in quoted patch path".to_owned(),
                    });
                };
                let Some(third @ b'0'..=b'7') = bytes.next() else {
                    return Err(WorktreeError::InvalidPatch {
                        reason: "truncated or invalid octal escape in quoted patch path".to_owned(),
                    });
                };
                let decoded = first
                    .saturating_sub(b'0')
                    .saturating_mul(64)
                    .saturating_add(second.saturating_sub(b'0').saturating_mul(8))
                    .saturating_add(third.saturating_sub(b'0'));
                if decoded == 0 {
                    return Err(WorktreeError::InvalidPatch {
                        reason: "quoted patch path must not encode NUL byte".to_owned(),
                    });
                }
                out.push(decoded);
            }
            _ => {
                return Err(WorktreeError::InvalidPatch {
                    reason: "unsupported escape sequence in quoted patch path".to_owned(),
                });
            }
        }
    }
    String::from_utf8(out).map_err(|_| WorktreeError::InvalidPatch {
        reason: "quoted patch path decoded to invalid UTF-8".to_owned(),
    })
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
    fn detects_hunk_body_smuggling_and_rejects_prefix_mismatches() {
        let smuggled_safe = "\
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
        let extracted = extract_and_validate_patch_paths(smuggled_safe, false).unwrap();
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

        for bad_prefix in [
            "--- /dev/null\n+++ x/secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ /secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ ./secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ b//secret.txt\n@@ -0,0 +1 @@\n+hi\n",
            "--- /dev/null\n+++ b/trail.txt   \n@@ -0,0 +1 @@\n+hi\n",
            "--- x/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n",
        ] {
            assert!(
                extract_and_validate_patch_paths(bad_prefix, false).is_err(),
                "non-standard prefix accepted: `{bad_prefix}`"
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
