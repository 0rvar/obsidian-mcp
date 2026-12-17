//! Line and Markdown structure helpers shared by the operations.

/// A note's lines, split on `\n` with any `\r` kept; a final newline ends the
/// last line rather than starting an empty one.
pub fn lines(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let content = content.strip_suffix('\n').unwrap_or(content);
    content.split('\n').collect()
}

/// Byte offsets where each line starts, for mapping offsets to line numbers.
pub struct LineIndex(Vec<usize>);

impl LineIndex {
    pub fn new(content: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(content.match_indices('\n').map(|(i, _)| i + 1));
        Self(starts)
    }

    /// The 1-based line holding byte `offset`.
    pub fn line_of(&self, offset: usize) -> usize {
        self.0.partition_point(|&start| start <= offset)
    }
}

/// A heading (ATX or setext) outside front matter and fenced code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heading {
    pub level: u8,
    pub text: String,
    /// 1-based line number.
    pub line: usize,
    /// Byte offset where the heading's line starts.
    pub start: usize,
}

/// Lines with their start offsets and without their line ending.
fn lines_with_offsets(content: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut offset = 0;
    content.split_inclusive('\n').map(move |raw| {
        let start = offset;
        offset += raw.len();
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        (start, line.strip_suffix('\r').unwrap_or(line))
    })
}

/// How many lines the front matter block takes (0 without one). Front
/// matter opens with `---` on the first line and closes with `---` or `...`.
fn front_matter_lines(content: &str) -> usize {
    let mut lines = lines_with_offsets(content).map(|(_, l)| l);
    if lines.next() != Some("---") {
        return 0;
    }
    for (i, line) in lines.enumerate() {
        if line == "---" || line == "..." {
            return i + 2;
        }
    }
    0
}

fn fence(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let c = trimmed.chars().next().filter(|c| *c == '`' || *c == '~')?;
    let n = trimmed.chars().take_while(|x| *x == c).count();
    (n >= 3).then_some((c, n))
}

fn atx_heading(line: &str) -> Option<(u8, String)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let level = trimmed.chars().take_while(|c| *c == '#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &trimmed[level..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut text = rest.trim();
    // A closing sequence of #s, set off by a space, is not part of the text.
    let without = text.trim_end_matches('#');
    if without.len() < text.len() && (without.is_empty() || without.ends_with([' ', '\t'])) {
        text = without.trim_end();
    }
    Some((level as u8, text.to_string()))
}

/// The level a setext underline gives the line above it: 1 for `=`, 2 for
/// `-` (at least two, so a lone `-`, an empty list item, is not one).
fn setext_underline(line: &str) -> Option<u8> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let marks = trimmed.trim_end();
    let c = marks.chars().next()?;
    let level = match c {
        '=' => 1,
        '-' if marks.len() >= 2 => 2,
        _ => return None,
    };
    marks.chars().all(|x| x == c).then_some(level)
}

/// Whether a line can be the one-line paragraph a setext underline turns
/// into a heading: not a list item, quote, table row or indented code.
fn paragraph_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches(' ');
    !trimmed.is_empty()
        && line.len() - trimmed.len() <= 3
        && !trimmed.starts_with(['>', '|', '\t'])
        && !crate::edit::is_list_item(trimmed)
}

/// The note's headings, ATX (`# Title`) and setext (a one-line paragraph
/// underlined with `===` or `---`), skipping front matter and fenced code
/// blocks.
pub fn headings(content: &str) -> Vec<Heading> {
    let skip = front_matter_lines(content);
    let mut open: Option<(char, usize)> = None;
    let mut found = Vec::new();
    // A one-line paragraph that a setext underline could make a heading:
    // (line index, start offset, text).
    let mut candidate: Option<(usize, usize, &str)> = None;
    // Whether the previous line ended a block (start, blank, heading, fence).
    let mut boundary = true;
    for (i, (start, line)) in lines_with_offsets(content).enumerate() {
        if i < skip {
            continue;
        }
        if let Some((c, n)) = fence(line) {
            match open {
                None => open = Some((c, n)),
                Some((oc, on)) if c == oc && n >= on && line.trim().chars().all(|x| x == c) => {
                    open = None
                }
                _ => {}
            }
            candidate = None;
            boundary = true;
            continue;
        }
        if open.is_some() {
            continue;
        }
        if let Some((level, text)) = atx_heading(line) {
            found.push(Heading {
                level,
                text,
                line: i + 1,
                start,
            });
            candidate = None;
            boundary = true;
            continue;
        }
        if let (Some((at, from, text)), Some(level)) = (candidate, setext_underline(line)) {
            found.push(Heading {
                level,
                text: text.trim().to_string(),
                line: at + 1,
                start: from,
            });
            candidate = None;
            boundary = true;
            continue;
        }
        let blank = line.trim().is_empty();
        candidate = (boundary && paragraph_line(line)).then_some((i, start, line));
        boundary = blank;
    }
    found
}

/// The top-level keys of the note's front matter, in order.
pub fn front_matter_keys(content: &str) -> Vec<String> {
    let n = front_matter_lines(content);
    if n == 0 {
        return Vec::new();
    }
    lines_with_offsets(content)
        .take(n - 1)
        .skip(1)
        .filter(|(_, line)| !line.starts_with([' ', '\t', '#', '-']))
        .filter_map(|(_, line)| {
            let (key, _) = line.split_once(':')?;
            let key = key.trim().trim_matches(['"', '\'']);
            (!key.is_empty()).then(|| key.to_string())
        })
        .collect()
}

/// At most `max` bytes of `text`, cut at a character boundary, with `…`
/// marking a cut.
pub fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_keep_carriage_returns_and_drop_one_final_newline() {
        assert_eq!(lines(""), Vec::<&str>::new());
        assert_eq!(lines("\n"), [""]);
        assert_eq!(lines("a\n\n"), ["a", ""]);
        assert_eq!(lines("a\r\nb"), ["a\r", "b"]);
    }

    #[test]
    fn line_index_maps_offsets_to_one_based_lines() {
        let index = LineIndex::new("ab\ncd\n");
        assert_eq!(index.line_of(0), 1);
        assert_eq!(index.line_of(2), 1);
        assert_eq!(index.line_of(3), 2);
        assert_eq!(index.line_of(6), 3);
    }

    #[test]
    fn setext_headings_are_headings() {
        let note = "Title\n=====\n\nSection\n---\ntext\n\n- item\n--\n\none\ntwo\n---\n\n---\n";
        let found: Vec<_> = headings(note)
            .into_iter()
            .map(|h| (h.level, h.text, h.line, h.start))
            .collect();
        assert_eq!(
            found,
            vec![(1, "Title".into(), 1, 0), (2, "Section".into(), 4, 13)]
        );
    }

    #[test]
    fn headings_skip_front_matter_and_code_and_strip_closing_hashes() {
        let note = "---\ntitle: x\n# not\n---\n# One ##\ntext\n```\n# code\n```\n## Two\n#tag\n   ### Three #\n";
        let found: Vec<_> = headings(note)
            .into_iter()
            .map(|h| (h.level, h.text, h.line))
            .collect();
        assert_eq!(
            found,
            [
                (1, "One".to_string(), 5),
                (2, "Two".to_string(), 10),
                (3, "Three".to_string(), 12)
            ]
        );
    }

    #[test]
    fn front_matter_keys_are_the_top_level_ones() {
        let note = "---\ntitle: A\ntags:\n  - x\n- y\ndescription: \"d: e\"\n---\nbody: no\n";
        assert_eq!(front_matter_keys(note), ["title", "tags", "description"]);
        assert!(front_matter_keys("title: no\n").is_empty());
        assert!(front_matter_keys("---\ntitle: unclosed\n").is_empty());
    }

    #[test]
    fn clipping_never_splits_a_character() {
        assert_eq!(clip("åäö", 3), "å…");
        assert_eq!(clip("abc", 3), "abc");
    }
}
