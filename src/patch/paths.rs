//! Git unified-diff path token parsing, prefix stripping, and octal-escape unquoting.

use crate::error::WorktreeError;

pub(super) fn strip_diff_prefix(
    raw_token: &str,
    expected_prefix: &str,
) -> Result<Option<String>, WorktreeError> {
    // Strip optional trailing tab marker (git diff appends `\t` after filenames containing spaces)
    // without stripping spaces from the filename itself.
    let token = raw_token.split('\t').next().unwrap_or(raw_token);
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

pub(super) fn parse_diff_git_paths(rest: &str) -> Result<(String, String), WorktreeError> {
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

pub(super) fn unquote_git_path(token: &str) -> Result<String, WorktreeError> {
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
