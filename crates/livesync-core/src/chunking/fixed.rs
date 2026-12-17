//! Fixed-size chunking (V1/V2).
//!
//! V1: Simple fixed-size chunking at byte boundaries
//! V2: Splitting-limit-capped with delimiter-based splitting (MAX_ITEMS=100)
//!     - Code block awareness (``` markers force boundaries in markdown)
//!     - File-type-specific delimiters (PDF uses `/`, JSON uses `,`)

/// Maximum number of chunks allowed in V2 algorithm.
const MAX_ITEMS: usize = 100;

/// Code fence marker (3 backticks).
const CODE_FENCE_3: &[u8] = b"```";

/// Code fence marker (4 backticks, for nesting).
const CODE_FENCE_4: &[u8] = b"````";

/// File type hint for delimiter selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileType {
    /// Plain text or unknown - uses newline delimiter
    #[default]
    Text,
    /// Markdown - uses newline + code block awareness
    Markdown,
    /// PDF content - uses `/` delimiter
    Pdf,
    /// JSON - uses `,` delimiter
    Json,
}

impl FileType {
    /// Detect file type from file path extension.
    pub fn from_path(path: &str) -> Self {
        let path_lower = path.to_lowercase();
        if path_lower.ends_with(".md") || path_lower.ends_with(".markdown") {
            FileType::Markdown
        } else if path_lower.ends_with(".pdf") {
            FileType::Pdf
        } else if path_lower.ends_with(".json") {
            FileType::Json
        } else {
            FileType::Text
        }
    }

    /// Get the primary delimiter byte for this file type.
    fn delimiter(&self) -> u8 {
        match self {
            FileType::Text | FileType::Markdown => b'\n',
            FileType::Pdf => b'/',
            FileType::Json => b',',
        }
    }

    /// Whether this file type uses code block awareness.
    fn has_code_blocks(&self) -> bool {
        matches!(self, FileType::Markdown)
    }
}

/// Split content into fixed-size chunks (V1 algorithm).
///
/// Chunks are split at approximately `chunk_size` bytes, but adjusted
/// to avoid splitting in the middle of UTF-8 multi-byte sequences.
pub fn split_fixed(content: &str, chunk_size: usize) -> Vec<String> {
    if content.is_empty() {
        return vec![];
    }

    if content.len() <= chunk_size {
        return vec![content.to_string()];
    }

    let mut chunks = Vec::new();
    let mut start = 0;
    let bytes = content.as_bytes();

    while start < bytes.len() {
        let mut end = (start + chunk_size).min(bytes.len());

        // Ensure we don't split in the middle of a UTF-8 character.
        // UTF-8 continuation bytes have the pattern 10xxxxxx (0x80-0xBF).
        while end < bytes.len() && is_utf8_continuation(bytes[end]) {
            end += 1;
        }

        chunks.push(content[start..end].to_string());
        start = end;
    }

    chunks
}

/// Check if a byte is a UTF-8 continuation byte.
#[inline]
fn is_utf8_continuation(b: u8) -> bool {
    (b & 0xC0) == 0x80
}

/// Split content using V2 splitting-limit-capped algorithm.
///
/// This algorithm:
/// 1. Tries to split at delimiter boundaries (newlines)
/// 2. Limits total chunks to MAX_ITEMS (100)
/// 3. Dynamically adjusts minimum piece size if content is too large
///
/// Based on LiveSync's `splitPieces2V2` implementation.
pub fn split_v2(content: &str, piece_size: usize) -> Vec<String> {
    split_v2_with_file_type(content, piece_size, FileType::Text)
}

/// Split content using V2 algorithm with file-type-specific behavior.
///
/// For markdown files, this enables code block awareness - chunk boundaries
/// are forced at code fence markers (``` and ````) to keep code blocks together.
pub fn split_v2_with_file_type(
    content: &str,
    piece_size: usize,
    file_type: FileType,
) -> Vec<String> {
    if content.is_empty() {
        return vec![];
    }

    if content.len() <= piece_size {
        return vec![content.to_string()];
    }

    let bytes = content.as_bytes();
    let file_len = bytes.len();
    let delimiter = file_type.delimiter();
    let use_code_blocks = file_type.has_code_blocks();

    // Find code fence positions if markdown
    let code_fences = if use_code_blocks {
        find_code_fence_positions(bytes)
    } else {
        Vec::new()
    };

    // Calculate minimum piece size to stay under MAX_ITEMS limit
    let min_piece_size = if file_len > piece_size * MAX_ITEMS {
        (file_len / MAX_ITEMS) + 1
    } else {
        piece_size / 10
    };

    let mut chunks = Vec::new();
    let mut start = 0;

    while start < file_len && chunks.len() < MAX_ITEMS {
        let target_end = (start + piece_size).min(file_len);

        if target_end >= file_len {
            chunks.push(content[start..].to_string());
            start = file_len;
            break;
        }

        let min_end = start + min_piece_size;
        let search_start = min_end.min(target_end);
        let mut best_split = target_end;

        // First, check for code fence boundaries within range (priority for markdown)
        if use_code_blocks {
            if let Some(fence_pos) = find_nearest_code_fence(&code_fences, search_start, target_end)
            {
                best_split = fence_pos;
            }
        }

        // If no code fence found (or not markdown), try delimiter
        if best_split == target_end {
            for pos in search_start..=target_end {
                if pos < file_len && bytes[pos] == delimiter {
                    best_split = pos + 1;
                    break;
                }
            }
        }

        // If no delimiter found, try searching backwards
        if best_split == target_end {
            for pos in (min_end..target_end).rev() {
                if bytes[pos] == delimiter {
                    best_split = pos + 1;
                    break;
                }
            }
        }

        // Ensure valid UTF-8 boundary
        while best_split < file_len && is_utf8_continuation(bytes[best_split]) {
            best_split += 1;
        }

        // Ensure minimum progress
        if best_split <= start {
            best_split = target_end;
            while best_split < file_len && is_utf8_continuation(bytes[best_split]) {
                best_split += 1;
            }
        }

        chunks.push(content[start..best_split].to_string());
        start = best_split;
    }

    // If we hit MAX_ITEMS but still have content, add the rest as a final chunk
    if start < file_len && chunks.len() == MAX_ITEMS {
        let last = chunks.pop().unwrap();
        chunks.push(format!("{}{}", last, &content[start..]));
    }

    chunks
}

/// Find all code fence boundary positions (positions just after the newline following a fence).
fn find_code_fence_positions(bytes: &[u8]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        // Check for start of line (beginning of file or after newline)
        let at_line_start = i == 0 || bytes[i - 1] == b'\n';

        if at_line_start {
            // Skip leading whitespace (spaces/tabs allowed before code fence)
            let mut fence_start = i;
            while fence_start < bytes.len()
                && (bytes[fence_start] == b' ' || bytes[fence_start] == b'\t')
            {
                fence_start += 1;
            }

            // Check for code fence (4 backticks first, then 3)
            let is_fence = if fence_start + 4 <= bytes.len()
                && &bytes[fence_start..fence_start + 4] == CODE_FENCE_4
            {
                true
            } else if fence_start + 3 <= bytes.len()
                && &bytes[fence_start..fence_start + 3] == CODE_FENCE_3
            {
                true
            } else {
                false
            };

            if is_fence {
                // Find end of line
                let mut line_end = fence_start;
                while line_end < bytes.len() && bytes[line_end] != b'\n' {
                    line_end += 1;
                }
                // Position after the newline (or end of content)
                let boundary = if line_end < bytes.len() {
                    line_end + 1
                } else {
                    line_end
                };
                positions.push(boundary);
                i = boundary;
                continue;
            }
        }

        i += 1;
    }

    positions
}

/// Find the nearest code fence position within the search range.
fn find_nearest_code_fence(fences: &[usize], min_pos: usize, max_pos: usize) -> Option<usize> {
    for &pos in fences {
        if pos >= min_pos && pos <= max_pos {
            return Some(pos);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_pieces_rebuild_a_note_of_exactly_the_piece_limit() {
        let content = "x".repeat(10 * MAX_ITEMS);
        let pieces = split_v2(&content, 10);
        assert_eq!(pieces.len(), MAX_ITEMS);
        assert_eq!(pieces.concat(), content);
    }

    #[test]
    fn test_split_fixed_empty() {
        assert!(split_fixed("", 100).is_empty());
    }

    #[test]
    fn test_split_fixed_small() {
        let chunks = split_fixed("hello", 100);
        assert_eq!(chunks, vec!["hello"]);
    }

    #[test]
    fn test_split_fixed_exact() {
        let content = "abcdefghij";
        let chunks = split_fixed(content, 5);
        assert_eq!(chunks, vec!["abcde", "fghij"]);
    }

    #[test]
    fn test_split_fixed_uneven() {
        let content = "abcdefghijk";
        let chunks = split_fixed(content, 5);
        assert_eq!(chunks, vec!["abcde", "fghij", "k"]);
    }

    #[test]
    fn test_split_fixed_utf8() {
        // "héllo" = h, é (2 bytes), l, l, o = 6 bytes total
        let content = "héllo";
        let chunks = split_fixed(content, 2);
        // Should not split é in the middle
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0], "hé"); // 3 bytes but valid
        assert_eq!(chunks[1], "ll");
        assert_eq!(chunks[2], "o");
    }

    #[test]
    fn test_split_fixed_multibyte() {
        // Each emoji is 4 bytes (😀 = bytes 0-3, 😁 = bytes 4-7, 😂 = bytes 8-11)
        let content = "😀😁😂";
        let chunks = split_fixed(content, 5);
        // At 5 bytes we're in the middle of 😁, so advance to byte 8
        // Result: ["😀😁", "😂"]
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], "😀😁");
        assert_eq!(chunks[1], "😂");

        // With chunk_size=4, we get exact emoji boundaries
        let chunks_exact = split_fixed(content, 4);
        assert_eq!(chunks_exact.len(), 3);
        assert_eq!(chunks_exact[0], "😀");
        assert_eq!(chunks_exact[1], "😁");
        assert_eq!(chunks_exact[2], "😂");
    }

    #[test]
    fn test_split_fixed_mixed_utf8() {
        let content = "ab😀cd";
        let chunks = split_fixed(content, 3);
        // "ab" = 2 bytes, "😀" = 4 bytes, "cd" = 2 bytes
        // At position 3, we're in the middle of the emoji, so advance to 6
        assert_eq!(chunks[0], "ab😀");
        assert_eq!(chunks[1], "cd");
    }

    #[test]
    fn test_v1_default_size() {
        let content = "x".repeat(300 * 1024);
        let chunks = split_fixed(&content, 250 * 1024);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 250 * 1024);
        assert_eq!(chunks[1].len(), 50 * 1024);
    }

    #[test]
    fn test_v2_default_size() {
        let content = "x".repeat(100 * 1024);
        let chunks = split_fixed(&content, 64 * 1024);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 64 * 1024);
        assert_eq!(chunks[1].len(), 36 * 1024);
    }

    // V2 algorithm tests

    #[test]
    fn test_split_v2_empty() {
        assert!(split_v2("", 100).is_empty());
    }

    #[test]
    fn test_split_v2_small() {
        let chunks = split_v2("hello", 100);
        assert_eq!(chunks, vec!["hello"]);
    }

    #[test]
    fn test_split_v2_at_newlines() {
        let content = "line1\nline2\nline3\nline4\n";
        let chunks = split_v2(content, 10);
        // Should split at newline boundaries
        assert!(chunks.len() >= 2);
        // Each chunk should end with newline (except possibly the last)
        for chunk in &chunks[..chunks.len() - 1] {
            assert!(
                chunk.ends_with('\n'),
                "chunk {:?} should end with newline",
                chunk
            );
        }
        // Reconstruct should equal original
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }

    #[test]
    fn test_split_v2_no_newlines() {
        let content = "x".repeat(100);
        let chunks = split_v2(&content, 30);
        // Without newlines, should fall back to fixed-size splitting
        assert!(chunks.len() >= 3);
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }

    #[test]
    fn test_split_v2_max_items_limit() {
        // Create content that would exceed MAX_ITEMS if not limited
        let lines: Vec<String> = (0..200).map(|i| format!("line{}\n", i)).collect();
        let content = lines.join("");
        let chunks = split_v2(&content, 10);
        // Should not exceed MAX_ITEMS (100)
        assert!(chunks.len() <= 100, "got {} chunks", chunks.len());
        // Content should be preserved
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }

    #[test]
    fn test_split_v2_utf8_safety() {
        // Content with multi-byte characters
        let content = "Hello 世界!\n".repeat(50);
        let chunks = split_v2(&content, 20);
        // All chunks should be valid UTF-8
        for chunk in &chunks {
            assert!(
                chunk.is_ascii() || chunk.chars().count() > 0,
                "invalid UTF-8: {:?}",
                chunk
            );
        }
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }

    // Code block detection tests

    #[test]
    fn test_file_type_detection() {
        assert_eq!(FileType::from_path("test.md"), FileType::Markdown);
        assert_eq!(FileType::from_path("test.MD"), FileType::Markdown);
        assert_eq!(FileType::from_path("test.markdown"), FileType::Markdown);
        assert_eq!(FileType::from_path("test.pdf"), FileType::Pdf);
        assert_eq!(FileType::from_path("test.json"), FileType::Json);
        assert_eq!(FileType::from_path("test.txt"), FileType::Text);
        assert_eq!(FileType::from_path("test"), FileType::Text);
    }

    #[test]
    fn test_file_type_delimiter() {
        assert_eq!(FileType::Text.delimiter(), b'\n');
        assert_eq!(FileType::Markdown.delimiter(), b'\n');
        assert_eq!(FileType::Pdf.delimiter(), b'/');
        assert_eq!(FileType::Json.delimiter(), b',');
    }

    #[test]
    fn test_find_code_fence_positions() {
        let content = "text\n```rust\ncode\n```\nmore text";
        let positions = find_code_fence_positions(content.as_bytes());
        assert_eq!(positions.len(), 2);
        // First fence ends at position after "```rust\n"
        assert_eq!(&content[..positions[0]], "text\n```rust\n");
        // Second fence ends at position after "```\n"
        assert_eq!(&content[..positions[1]], "text\n```rust\ncode\n```\n");
    }

    #[test]
    fn test_find_code_fence_positions_with_indent() {
        let content = "text\n  ```\ncode\n  ```\nmore";
        let positions = find_code_fence_positions(content.as_bytes());
        // Indented code fences are valid
        assert_eq!(positions.len(), 2);
    }

    #[test]
    fn test_find_code_fence_positions_four_backticks() {
        let content = "````\nnested\n```\nstill nested\n```\n````\nend";
        let positions = find_code_fence_positions(content.as_bytes());
        // Should find both ```` fences
        assert!(positions.len() >= 2);
    }

    #[test]
    fn test_split_v2_markdown_code_blocks() {
        // Create content with a code block in the middle
        let before = "x".repeat(50);
        let code_block = "\n```rust\nfn main() {}\n```\n";
        let after = "y".repeat(50);
        let content = format!("{}{}{}", before, code_block, after);

        let chunks = split_v2_with_file_type(&content, 60, FileType::Markdown);

        // Verify content is preserved
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);

        // The code block boundaries should influence chunk splits
        assert!(chunks.len() >= 2);
    }

    #[test]
    fn test_split_v2_json_comma_delimiter() {
        let content = r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8}"#;
        let chunks = split_v2_with_file_type(content, 20, FileType::Json);

        // Should split at commas when possible
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);

        // Most chunks (except last) should end at comma boundaries
        for chunk in &chunks[..chunks.len().saturating_sub(1)] {
            let trimmed = chunk.trim_end();
            if !trimmed.is_empty() {
                // JSON chunks should end with comma or brace
                let last_char = trimmed.chars().last().unwrap();
                assert!(
                    last_char == ',' || last_char == '{' || last_char == '}',
                    "chunk {:?} doesn't end at JSON boundary",
                    chunk
                );
            }
        }
    }

    #[test]
    fn test_split_v2_pdf_slash_delimiter() {
        // Simulated PDF content with path separators
        let content = "/Type/Page/Contents 1 0 R/MediaBox[0 0 612 792]/Parent 2 0 R";
        let chunks = split_v2_with_file_type(content, 20, FileType::Pdf);

        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }
}
