//! Case-insensitive term search over the mirror, by linear scan.

use serde::Serialize;

use crate::text::{headings, LineIndex};

/// The most snippets one search result carries.
const MAX_SNIPPETS: usize = 3;
/// About how many characters one snippet holds.
const SNIPPET_CHARS: usize = 200;
/// How many characters of a snippet come before the match.
const SNIPPET_LEAD: usize = 60;

/// One line of a note around a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snippet {
    /// 1-based line number.
    pub line: usize,
    pub text: String,
}

/// Text lowercased, with the original byte offset behind every byte of the
/// lowered text (and one past the end), so matches map back to the source.
struct Folded {
    text: String,
    origin: Vec<usize>,
}

fn fold(source: &str) -> Folded {
    let mut text = String::with_capacity(source.len());
    let mut origin = Vec::with_capacity(source.len() + 1);
    for (at, c) in source.char_indices() {
        for lower in c.to_lowercase() {
            text.push(lower);
            origin.extend(std::iter::repeat_n(at, lower.len_utf8()));
        }
    }
    origin.push(source.len());
    Folded { text, origin }
}

/// The query's distinct terms, lowercased, in order: quoted phrases kept
/// whole, everything else split on whitespace. An unterminated quote runs
/// to the end. Parsing stops once `limit` terms are found.
pub fn parse_query(query: &str, limit: usize) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for term in query
        .split('"')
        .enumerate()
        .flat_map(|(i, part)| {
            if i % 2 == 1 {
                vec![part.trim()]
            } else {
                part.split_whitespace().collect()
            }
        })
        .map(|t| fold(t).text)
        .filter(|t| !t.is_empty())
    {
        if !terms.contains(&term) {
            terms.push(term);
            if terms.len() >= limit {
                break;
            }
        }
    }
    terms
}

/// Which of `terms` occur in the note's path or content.
pub fn terms_present(path: &str, content: &str, terms: &[String]) -> Vec<bool> {
    let folded_path = fold(path).text;
    let body = fold(content).text;
    terms
        .iter()
        .map(|t| folded_path.contains(t.as_str()) || body.contains(t.as_str()))
        .collect()
}

/// How one note matched the query.
pub struct Scored {
    /// Hits in the path or in headings.
    pub title_hits: usize,
    pub hits: usize,
    pub snippets: Vec<Snippet>,
}

/// Scores a note against `terms`; `None` unless every term occurs in its
/// path or content.
pub fn score(path: &str, content: &str, terms: &[String]) -> Option<Scored> {
    let folded_path = fold(path).text;
    let body = fold(content);
    if !terms
        .iter()
        .all(|t| folded_path.contains(t.as_str()) || body.text.contains(t.as_str()))
    {
        return None;
    }
    let index = LineIndex::new(content);
    let heading_lines: Vec<usize> = headings(content).into_iter().map(|h| h.line).collect();
    let mut title_hits = 0;
    let mut hits = 0;
    // Per line: (first match offset in the original, distinct terms).
    let mut lines: std::collections::BTreeMap<usize, (usize, usize)> = Default::default();
    for term in terms {
        let in_path = folded_path.matches(term.as_str()).count();
        title_hits += in_path;
        hits += in_path;
        // Matches come in text order, so a line repeats only consecutively.
        let mut last_line = None;
        for (at, _) in body.text.match_indices(term.as_str()) {
            let source_at = body.origin[at];
            let line = index.line_of(source_at);
            hits += 1;
            if heading_lines.binary_search(&line).is_ok() {
                title_hits += 1;
            }
            let entry = lines.entry(line).or_insert((source_at, 0));
            entry.0 = entry.0.min(source_at);
            if last_line != Some(line) {
                last_line = Some(line);
                entry.1 += 1;
            }
        }
    }
    let mut best: Vec<(usize, usize, usize)> = lines
        .into_iter()
        .map(|(line, (at, terms))| (line, at, terms))
        .collect();
    best.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    best.truncate(MAX_SNIPPETS);
    best.sort_unstable();
    let snippets = best
        .into_iter()
        .map(|(line, at, _)| Snippet {
            line,
            text: snippet(content, at),
        })
        .collect();
    Some(Scored {
        title_hits,
        hits,
        snippets,
    })
}

/// About [`SNIPPET_CHARS`] characters of the line holding byte `at`, starting
/// a little before it, with `…` where the line was cut.
fn snippet(content: &str, at: usize) -> String {
    let start = content[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = content[at..].find('\n').map_or(content.len(), |i| at + i);
    let line = content[start..end].trim_end_matches('\r');
    let before = content[start..at.min(start + line.len())].chars().count();
    let skip = before.saturating_sub(SNIPPET_LEAD);
    let total = line.chars().count();
    let mut text: String = line.chars().skip(skip).take(SNIPPET_CHARS).collect();
    if skip > 0 {
        text.insert(0, '…');
    }
    if skip + SNIPPET_CHARS < total {
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_split_on_whitespace_and_keep_quoted_phrases() {
        assert_eq!(
            parse_query(r#"  Foo "Bar Baz"  qux"unterminated phrase"#, usize::MAX),
            ["foo", "bar baz", "qux", "unterminated phrase"]
        );
        assert!(parse_query(r#" "" "#, usize::MAX).is_empty());
    }

    #[test]
    fn folding_maps_back_to_the_original_offsets() {
        // 'İ' lowercases to two characters, three bytes.
        let folded = fold("aİb");
        assert_eq!(folded.text, "ai\u{307}b");
        assert_eq!(folded.origin, [0, 1, 1, 1, 3, 4]);
    }

    #[test]
    fn snippets_cut_long_multibyte_lines_on_character_boundaries() {
        let line = format!("{}needle{}", "å".repeat(300), "ö".repeat(300));
        let content = format!("first\n{line}\n");
        let scored = score("a.md", &content, &["needle".into()]).unwrap();
        assert_eq!(scored.snippets.len(), 1);
        let s = &scored.snippets[0];
        assert_eq!(s.line, 2);
        assert!(s.text.starts_with('…') && s.text.ends_with('…'));
        assert!(s.text.contains("needle"));
        assert_eq!(s.text.chars().count(), SNIPPET_CHARS + 2);
    }

    #[test]
    fn every_term_must_occur_in_path_or_content() {
        assert!(score("Work/plan.md", "budget", &["plan".into(), "budget".into()]).is_some());
        assert!(score("Work/plan.md", "budget", &["plan".into(), "cost".into()]).is_none());
        let s = score("a.md", "# Budget\nbudget budget", &["budget".into()]).unwrap();
        assert_eq!((s.title_hits, s.hits), (1, 3));
    }
}
