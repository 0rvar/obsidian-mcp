//! Pure text transformations behind `edit` and `append`.

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::text::{clip, headings, lines, LineIndex};
use crate::MAX_NOTE_BYTES;

/// One exact-text replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit {
    pub old_string: String,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// A changed region of the edited note, with a line of context either side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeContext {
    /// 1-based line number of the first line of `text`.
    pub first_line: usize,
    pub text: String,
}

/// The most match lines an ambiguity error lists.
const MAX_AMBIGUOUS_LINES: usize = 10;
/// The most change contexts one edit returns.
const MAX_CONTEXTS: usize = 10;
/// The most bytes of one change context.
const MAX_CONTEXT_BYTES: usize = 1000;
/// Lines of context shown before and after each changed region.
const CONTEXT_LINES: usize = 1;
/// The most edits one call may make.
pub const MAX_EDITS: usize = 100;
/// The most replacements one call may make, over all its edits.
pub const MAX_REPLACEMENTS: usize = 10_000;

/// Start offsets of `needle` in `haystack`, overlapping occurrences included
/// ("aa" occurs twice in "aaa", which makes it no unique anchor), at most
/// `limit` of them.
fn overlapping_matches(haystack: &str, needle: &str, limit: usize) -> Vec<usize> {
    let mut found = Vec::new();
    let mut from = 0;
    while found.len() < limit {
        let Some(at) = haystack[from..].find(needle) else {
            break;
        };
        let at = from + at;
        found.push(at);
        from = at + haystack[at..].chars().next().map_or(1, char::len_utf8);
    }
    found
}

/// One replacement: where it was in the old text, how long the old and new
/// strings are, and where it starts in the new text.
struct Replacement {
    at: usize,
    old_len: usize,
    new_len: usize,
    new_at: usize,
}

/// Maps a range of the text before a set of replacements onto the text
/// after them, widening it over any replacement it overlaps.
fn map_range(reps: &[Replacement], (start, end): (usize, usize)) -> (usize, usize) {
    let shift = |p: usize, is_end: bool| {
        let i = reps.partition_point(|r| r.at + r.old_len <= p);
        if let Some(r) = reps.get(i) {
            if r.at < p {
                return if is_end {
                    r.new_at + r.new_len
                } else {
                    r.new_at
                };
            }
        }
        match i.checked_sub(1).map(|j| &reps[j]) {
            Some(r) => p - (r.at + r.old_len) + r.new_at + r.new_len,
            None => p,
        }
    };
    let new_start = shift(start, false);
    (new_start, shift(end, true).max(new_start))
}

/// `ranges` sorted, with overlapping and touching ones joined.
fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// The edited text, the number of replacements and the changed byte ranges
/// in the edited text.
pub type Applied = (String, usize, Vec<(usize, usize)>);

/// Applies `edits` in order, each to the result of the one before. The
/// result may not exceed [`MAX_NOTE_BYTES`], or the original size when
/// that is larger, so a note already over the limit can still shrink.
pub fn apply_edits(content: &str, edits: &[Edit]) -> Result<Applied> {
    let cap = MAX_NOTE_BYTES.max(content.len());
    if edits.is_empty() {
        return Err(VaultError::InvalidArgument(
            "edits must contain at least one edit".into(),
        ));
    }
    if edits.len() > MAX_EDITS {
        return Err(VaultError::InvalidArgument(format!(
            "one call may make at most {MAX_EDITS} edits; split the change into several calls"
        )));
    }
    let too_many = || {
        VaultError::InvalidArgument(format!(
            "one call may replace at most {MAX_REPLACEMENTS} places; make the change in smaller steps"
        ))
    };
    let mut text = content.to_string();
    let mut total = 0;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (index, edit) in edits.iter().enumerate() {
        let (old, new) = (edit.old_string.as_str(), edit.new_string.as_str());
        if old.is_empty() {
            return Err(VaultError::InvalidArgument(format!(
                "the edit at index {index} has an empty old_string"
            )));
        }
        if old == new {
            return Err(VaultError::InvalidArgument(format!(
                "the edit at index {index} has identical old_string and new_string"
            )));
        }
        // Two overlapping finds decide uniqueness; anything more uses the
        // non-overlapping scan, which stays linear however the old string
        // overlaps itself.
        let first = overlapping_matches(&text, old, 2);
        if first.is_empty() {
            return Err(VaultError::NoMatch { edit_index: index });
        }
        let positions: Vec<usize> = if first.len() == 1 {
            first
        } else {
            // replace_all replaces non-overlapping matches, left to right.
            let spread: Vec<usize> = text
                .match_indices(old)
                .map(|(at, _)| at)
                .take(MAX_REPLACEMENTS + 1)
                .collect();
            if !edit.replace_all {
                let mut found = spread;
                found.extend(first);
                found.sort_unstable();
                found.dedup();
                let index_of = LineIndex::new(&text);
                let mut lines: Vec<usize> = found.iter().map(|&at| index_of.line_of(at)).collect();
                lines.dedup();
                lines.truncate(MAX_AMBIGUOUS_LINES);
                return Err(VaultError::AmbiguousMatch {
                    edit_index: index,
                    count: found.len(),
                    lines,
                });
            }
            spread
        };
        if total + positions.len() > MAX_REPLACEMENTS {
            return Err(too_many());
        }
        // Bounded before replacing, so no intermediate text outgrows the cap.
        let size = (text.len() - positions.len() * old.len())
            .saturating_add(positions.len().saturating_mul(new.len()));
        if size > cap {
            return Err(VaultError::TooLarge);
        }
        let mut next = String::with_capacity(size);
        let mut reps = Vec::with_capacity(positions.len());
        let mut copied = 0;
        for at in positions {
            next.push_str(&text[copied..at]);
            reps.push(Replacement {
                at,
                old_len: old.len(),
                new_len: new.len(),
                new_at: next.len(),
            });
            next.push_str(new);
            copied = at + old.len();
        }
        next.push_str(&text[copied..]);
        ranges = ranges.into_iter().map(|r| map_range(&reps, r)).collect();
        ranges.extend(reps.iter().map(|r| (r.new_at, r.new_at + r.new_len)));
        ranges = merge_ranges(ranges);
        total += reps.len();
        text = next;
    }
    Ok((text, total, ranges))
}

/// The changed regions as numbered lines with context, merged where they
/// touch, in note order.
pub fn change_contexts(text: &str, ranges: &[(usize, usize)]) -> Vec<ChangeContext> {
    let all = lines(text);
    if all.is_empty() {
        return Vec::new();
    }
    let index = LineIndex::new(text);
    let mut spans: Vec<(usize, usize)> = ranges
        .iter()
        .map(|&(start, end)| {
            let first = index.line_of(start).min(all.len());
            let last = if end > start {
                index.line_of(end - 1)
            } else {
                first
            }
            .min(all.len());
            (
                first.saturating_sub(CONTEXT_LINES).max(1),
                (last + CONTEXT_LINES).min(all.len()),
            )
        })
        .collect();
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (first, last) in spans {
        match merged.last_mut() {
            Some(prev) if first <= prev.1 + 1 => prev.1 = prev.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    merged
        .into_iter()
        .take(MAX_CONTEXTS)
        .map(|(first, last)| ChangeContext {
            first_line: first,
            text: clip(&all[first - 1..last].join("\n"), MAX_CONTEXT_BYTES),
        })
        .collect()
}

fn trim_newlines_end(s: &str) -> &str {
    s.trim_end_matches(['\n', '\r'])
}

/// Whether `line` is a list item: `-`, `*` or `+`, or a number with `.`
/// or `)`, followed by a space (or ending the line), after any indent.
pub(crate) fn is_list_item(line: &str) -> bool {
    let line = line.trim_start();
    let rest = if let Some(rest) = line.strip_prefix(['-', '*', '+']) {
        rest
    } else {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=9).contains(&digits) {
            return false;
        }
        match line[digits..].strip_prefix(['.', ')']) {
            Some(rest) => rest,
            None => return false,
        }
    };
    rest.is_empty() || rest.starts_with([' ', '\t'])
}

/// `content` with `addition` at its end, or at the end of the section under
/// the first heading whose text is exactly `under_heading` (the section ends
/// at the next heading of the same or a higher level). Returns the new text
/// and the 1-based line where the addition starts.
///
/// A blank line separates the addition from the text before it, so it
/// starts a paragraph of its own, except where it continues a list: when
/// the last line before it and its own first line are both list items, it
/// goes on the next line. Nothing separates it from the start of an empty
/// note. The addition's line breaks are converted to the note's (CRLF when
/// the note has any).
pub fn append(
    content: &str,
    addition: &str,
    under_heading: Option<&str>,
) -> Result<(String, usize)> {
    let addition = addition.trim_matches(['\n', '\r']);
    if addition.is_empty() {
        return Err(VaultError::InvalidArgument(
            "content to append must not be empty".into(),
        ));
    }
    let eol = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let addition = addition.replace("\r\n", "\n");
    let addition = if eol == "\n" {
        addition
    } else {
        addition.replace('\n', eol)
    };
    let addition = addition.as_str();
    let at = match under_heading {
        None => content.len(),
        Some(wanted) => {
            let all = headings(content);
            let Some(i) = all.iter().position(|h| h.text == wanted) else {
                return Err(VaultError::HeadingNotFound {
                    available: all.into_iter().map(|h| h.text).take(50).collect(),
                });
            };
            let level = all[i].level;
            all[i + 1..]
                .iter()
                .find(|h| h.level <= level)
                .map_or(content.len(), |h| h.start)
        }
    };
    let (before, after) = content.split_at(at);
    let kept = trim_newlines_end(before);
    let gap = &before[kept.len()..];
    // Whatever separated the section from the next heading follows the
    // addition instead; at the end of the note, a final newline stays one.
    let tail = if after.is_empty() {
        if gap.is_empty() {
            ""
        } else {
            eol
        }
    } else if gap.is_empty() {
        eol
    } else {
        gap
    };
    let mut text = String::with_capacity(content.len() + addition.len() + 4);
    text.push_str(kept);
    if !kept.is_empty() {
        text.push_str(eol);
        let last_line = kept.rsplit('\n').next().unwrap_or(kept);
        let first_line = addition.split('\n').next().unwrap_or(addition);
        if !(is_list_item(last_line) && is_list_item(first_line)) {
            text.push_str(eol);
        }
    }
    let first_line = LineIndex::new(&text).line_of(text.len());
    text.push_str(addition);
    text.push_str(tail);
    text.push_str(after);
    if text.len() > MAX_NOTE_BYTES {
        return Err(VaultError::TooLarge);
    }
    Ok((text, first_line))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A long repeated passage with a long anchor that overlaps itself.
    #[test]
    fn overlapping_anchors_are_found_in_bounded_time() {
        let text = "a".repeat(250_000);
        let edits = [Edit {
            old_string: "a".repeat(125_000),
            new_string: "b".into(),
            replace_all: true,
        }];
        let started = std::time::Instant::now();
        let (edited, replacements, _) = apply_edits(&text, &edits).unwrap();
        assert_eq!((edited.as_str(), replacements), ("bb", 2));
        let unique = [Edit {
            replace_all: false,
            ..edits[0].clone()
        }];
        assert!(matches!(
            apply_edits(&text, &unique),
            Err(VaultError::AmbiguousMatch { .. })
        ));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }

    fn edit(old: &str, new: &str, all: bool) -> Edit {
        Edit {
            old_string: old.into(),
            new_string: new.into(),
            replace_all: all,
        }
    }

    #[test]
    fn uniqueness_counts_overlapping_occurrences_and_replace_all_does_not() {
        assert_eq!(
            apply_edits("aaa", &[edit("aa", "b", false)]).unwrap_err(),
            VaultError::AmbiguousMatch {
                edit_index: 0,
                count: 2,
                lines: vec![1]
            }
        );
        let (text, n, _) = apply_edits("aaaa", &[edit("aa", "b", true)]).unwrap();
        assert_eq!((text.as_str(), n), ("bb", 2));
        assert_eq!(overlapping_matches("åååå", "åå", 10).len(), 3);
    }

    #[test]
    fn a_later_failing_edit_fails_the_whole_set() {
        let err = apply_edits(
            "alpha beta",
            &[edit("alpha", "ALPHA", false), edit("alpha", "x", false)],
        )
        .unwrap_err();
        assert_eq!(err, VaultError::NoMatch { edit_index: 1 });
        assert!(matches!(
            apply_edits("a", &[edit("", "x", false)]),
            Err(VaultError::InvalidArgument(_))
        ));
        assert!(matches!(
            apply_edits("a", &[edit("a", "a", false)]),
            Err(VaultError::InvalidArgument(_))
        ));
        assert!(matches!(
            apply_edits("a", &[]),
            Err(VaultError::InvalidArgument(_))
        ));
    }

    #[test]
    fn ambiguity_lists_the_lines_of_the_matches() {
        let err = apply_edits("x\ny\nx\nx x\n", &[edit("x", "z", false)]).unwrap_err();
        assert_eq!(
            err,
            VaultError::AmbiguousMatch {
                edit_index: 0,
                count: 4,
                lines: vec![1, 3, 4]
            }
        );
    }

    #[test]
    fn edits_that_would_outgrow_the_cap_fail_before_replacing() {
        let text = "x ".repeat(1000);
        assert_eq!(
            apply_edits(&text, &[edit("x", &"y".repeat(300), true)]).unwrap_err(),
            VaultError::TooLarge
        );
    }

    #[test]
    fn change_ranges_follow_later_edits() {
        let text = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
        let (out, n, ranges) = apply_edits(
            text,
            &[edit("2\n", "two\nTWO\n", false), edit("8", "eight", false)],
        )
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(out, "1\ntwo\nTWO\n3\n4\n5\n6\n7\neight\n9\n");
        let contexts = change_contexts(&out, &ranges);
        assert_eq!(
            contexts,
            [
                ChangeContext {
                    first_line: 1,
                    text: "1\ntwo\nTWO\n3".into()
                },
                ChangeContext {
                    first_line: 8,
                    text: "7\neight\n9".into()
                }
            ]
        );
        // An edit inside an earlier change widens it rather than losing it.
        let (out, _, ranges) = apply_edits(
            "a\nb\nc\n",
            &[edit("b", "B1 B2", false), edit("B2", "X", false)],
        )
        .unwrap();
        assert_eq!(out, "a\nB1 X\nc\n");
        assert_eq!(map_range(&[], (1, 2)), (1, 2));
        assert_eq!(
            change_contexts(&out, &ranges),
            [ChangeContext {
                first_line: 1,
                text: "a\nB1 X\nc".into()
            }]
        );
    }

    #[test]
    fn a_deletion_still_shows_where_it_happened() {
        let (out, _, ranges) = apply_edits("a\nb\nc\nd\n", &[edit("c\n", "", false)]).unwrap();
        assert_eq!(out, "a\nb\nd\n");
        assert_eq!(
            change_contexts(&out, &ranges),
            [ChangeContext {
                first_line: 2,
                text: "b\nd".into()
            }]
        );
    }

    #[test]
    fn append_at_end_starts_a_paragraph_after_one_blank_line() {
        assert_eq!(append("a", "b", None).unwrap(), ("a\n\nb".into(), 3));
        assert_eq!(append("a\n", "b", None).unwrap(), ("a\n\nb\n".into(), 3));
        assert_eq!(
            append("a\n\n\n", "\nb\n", None).unwrap(),
            ("a\n\nb\n".into(), 3)
        );
        assert_eq!(append("", "b", None).unwrap(), ("b".into(), 1));
        assert_eq!(
            append("a\r\n", "b", None).unwrap(),
            ("a\r\n\r\nb\r\n".into(), 3)
        );
        assert!(matches!(
            append("a", "\n", None),
            Err(VaultError::InvalidArgument(_))
        ));
    }

    #[test]
    fn append_continues_a_list_on_the_next_line() {
        assert_eq!(append("- a\n", "- b", None).unwrap().0, "- a\n- b\n");
        assert_eq!(append("1. a\n", "2) b", None).unwrap().0, "1. a\n2) b\n");
        assert_eq!(
            append("  * a", "- [ ] b", None).unwrap().0,
            "  * a\n- [ ] b"
        );
        // Text after a list, or a list after text, is set off.
        assert_eq!(append("- a\n", "b", None).unwrap().0, "- a\n\nb\n");
        assert_eq!(append("a\n", "- b", None).unwrap().0, "a\n\n- b\n");
        assert!(!is_list_item("-not a list") && !is_list_item("2024.1 x") && is_list_item("-"));
    }

    #[test]
    fn append_uses_the_notes_line_endings_throughout() {
        let (out, _) = append("a\r\nb\r\n", "c\nd\r\ne", None).unwrap();
        assert_eq!(out, "a\r\nb\r\n\r\nc\r\nd\r\ne\r\n");
        let (out, _) = append("a\n", "c\r\nd", None).unwrap();
        assert_eq!(out, "a\n\nc\nd\n");
    }

    #[test]
    fn an_edit_may_shrink_a_note_over_the_limit_but_not_grow_it() {
        let big = format!("remove me\n{}", "y".repeat(MAX_NOTE_BYTES + 10));
        let edit = |old: &str, new: &str| Edit {
            old_string: old.into(),
            new_string: new.into(),
            replace_all: false,
        };
        assert!(apply_edits(&big, &[edit("remove me\n", "")]).is_ok());
        assert!(apply_edits(&big, &[edit("remove me", "remove me!")]).is_err());
    }

    #[test]
    fn append_under_a_heading_ends_its_section() {
        let note = "# Top\nintro\n## Tasks\n- one\n\n### Sub\n- deep\n\n## Notes\ntext\n";
        let (out, line) = append(note, "- two", Some("Tasks")).unwrap();
        assert_eq!(
            out,
            "# Top\nintro\n## Tasks\n- one\n\n### Sub\n- deep\n- two\n\n## Notes\ntext\n"
        );
        assert_eq!(line, 8);
        let (out, _) = append(note, "more", Some("Notes")).unwrap();
        assert!(out.ends_with("## Notes\ntext\n\nmore\n"));
        let (out, _) = append("## H", "x", Some("H")).unwrap();
        assert_eq!(out, "## H\n\nx");
        let (out, _) = append("## H\n## I\n", "x", Some("H")).unwrap();
        assert_eq!(out, "## H\n\nx\n## I\n");
        // A setext heading ends a section too.
        let (out, _) = append("## A\na\n\nB\n---\nb\n", "x", Some("A")).unwrap();
        assert_eq!(out, "## A\na\n\nx\n\nB\n---\nb\n");
        assert_eq!(
            append(note, "x", Some("tasks")).unwrap_err(),
            VaultError::HeadingNotFound {
                available: vec!["Top".into(), "Tasks".into(), "Sub".into(), "Notes".into()]
            }
        );
    }

    #[test]
    fn edits_and_replacements_per_call_are_capped() {
        let edit = |old: &str, new: &str, all: bool| Edit {
            old_string: old.into(),
            new_string: new.into(),
            replace_all: all,
        };
        let many: Vec<Edit> = (0..=MAX_EDITS).map(|_| edit("a", "b", true)).collect();
        assert!(matches!(
            apply_edits("a", &many),
            Err(VaultError::InvalidArgument(_))
        ));
        let wide = "a".repeat(MAX_REPLACEMENTS + 1);
        assert!(matches!(
            apply_edits(&wide, &[edit("a", "b", true)]),
            Err(VaultError::InvalidArgument(_))
        ));
        let half = "a".repeat(MAX_REPLACEMENTS / 2 + 1);
        assert!(matches!(
            apply_edits(&half, &[edit("a", "b", true), edit("b", "a", true)]),
            Err(VaultError::InvalidArgument(_))
        ));
        let (_, count, ranges) = apply_edits(
            &"a".repeat(1000),
            &[edit("a", "b", true), edit("b", "c", true)],
        )
        .unwrap();
        assert_eq!(count, 2000);
        assert_eq!(ranges, vec![(0, 1000)]);
    }
}
