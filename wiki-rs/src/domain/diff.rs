#![forbid(unsafe_code)]

use serde::Serialize;
use similar::{ChangeTag, TextDiff};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    Equal,
    Insert,
    Delete,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub content: String,
}

/// Computes a deterministic line-by-line diff between two page revisions.
pub fn compute_line_diff(old_text: &str, new_text: &str) -> Vec<DiffLine> {
    let diff = TextDiff::from_lines(old_text, new_text);
    let mut out = Vec::new();
    let mut old_idx = 1usize;
    let mut new_idx = 1usize;

    for change in diff.iter_all_changes() {
        let content = change.value().trim_end_matches('\n').to_owned();
        match change.tag() {
            ChangeTag::Equal => {
                out.push(DiffLine {
                    kind: DiffKind::Equal,
                    old_line: Some(old_idx),
                    new_line: Some(new_idx),
                    content,
                });
                old_idx += 1;
                new_idx += 1;
            }
            ChangeTag::Delete => {
                out.push(DiffLine {
                    kind: DiffKind::Delete,
                    old_line: Some(old_idx),
                    new_line: None,
                    content,
                });
                old_idx += 1;
            }
            ChangeTag::Insert => {
                out.push(DiffLine {
                    kind: DiffKind::Insert,
                    old_line: None,
                    new_line: Some(new_idx),
                    content,
                });
                new_idx += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_insert_and_delete() {
        let lines = compute_line_diff("a\nb\n", "a\nc\n");
        assert!(lines.iter().any(|l| l.kind == DiffKind::Delete && l.content == "b"));
        assert!(lines.iter().any(|l| l.kind == DiffKind::Insert && l.content == "c"));
    }
}
