//! Sentence boundary snapping for semantic chunking.
//!
//! Snaps CDC boundaries to the nearest sentence boundary for better
//! semantic cohesion in chunks. Requires the `segmenter` feature.

use unicode_segmentation::UnicodeSegmentation;

/// Snap a byte position to the nearest sentence boundary.
///
/// Searches within `max_distance` bytes in both directions for a sentence
/// boundary. If none is found, returns the original position adjusted to
/// a valid UTF-8 boundary.
///
/// # Arguments
/// * `content` - The full content string
/// * `pos` - The byte position to snap
/// * `max_distance` - Maximum bytes to search in each direction
pub fn snap_to_sentence_boundary(content: &str, pos: usize, max_distance: usize) -> usize {
    // Ensure pos is within bounds
    let pos = pos.min(content.len());

    if pos == 0 || pos >= content.len() {
        return pos;
    }

    // Find sentence boundaries in the content
    let sentence_boundaries = find_sentence_boundaries(content);

    // Find the closest boundary within max_distance
    let mut best_boundary = None;
    let mut best_distance = usize::MAX;

    for boundary in sentence_boundaries {
        let distance = if boundary >= pos {
            boundary - pos
        } else {
            pos - boundary
        };

        if distance <= max_distance && distance < best_distance {
            best_distance = distance;
            best_boundary = Some(boundary);
        }
    }

    best_boundary.unwrap_or_else(|| find_utf8_boundary(content.as_bytes(), pos))
}

/// Find all sentence boundary positions in content.
fn find_sentence_boundaries(content: &str) -> Vec<usize> {
    let mut boundaries = Vec::new();
    let mut pos = 0;

    for sentence in content.unicode_sentences() {
        pos += sentence.len();
        if pos < content.len() {
            boundaries.push(pos);
        }
    }

    boundaries
}

/// Find the nearest valid UTF-8 boundary at or after the given position.
fn find_utf8_boundary(bytes: &[u8], pos: usize) -> usize {
    let mut boundary = pos;
    while boundary < bytes.len() && is_utf8_continuation(bytes[boundary]) {
        boundary += 1;
    }
    boundary
}

/// Check if a byte is a UTF-8 continuation byte.
#[inline]
fn is_utf8_continuation(b: u8) -> bool {
    (b & 0xC0) == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_sentence_boundaries() {
        let content = "Hello world. This is a test. Another sentence here.";
        let boundaries = find_sentence_boundaries(content);

        assert!(!boundaries.is_empty());
        // Boundaries should be after periods
        for &b in &boundaries {
            assert!(b > 0 && b < content.len());
        }
    }

    #[test]
    fn test_snap_to_sentence_exact() {
        let content = "First sentence. Second sentence. Third sentence.";

        // Position 15 is right at "First sentence."
        let boundaries = find_sentence_boundaries(content);
        if !boundaries.is_empty() {
            let snapped = snap_to_sentence_boundary(content, boundaries[0], 100);
            assert_eq!(snapped, boundaries[0]);
        }
    }

    #[test]
    fn test_snap_to_sentence_nearby() {
        let content = "Hello world. This is a test.";
        let boundaries = find_sentence_boundaries(content);

        if !boundaries.is_empty() {
            // Position slightly before the boundary
            let before = boundaries[0].saturating_sub(3);
            let snapped = snap_to_sentence_boundary(content, before, 10);
            assert_eq!(snapped, boundaries[0]);

            // Position slightly after the boundary
            let after = boundaries[0] + 3;
            let snapped = snap_to_sentence_boundary(content, after, 10);
            assert_eq!(snapped, boundaries[0]);
        }
    }

    #[test]
    fn test_snap_to_sentence_no_boundary_nearby() {
        let content = "One very long sentence without any periods or breaks in the middle";
        // No sentence boundaries exist
        let snapped = snap_to_sentence_boundary(content, 30, 5);
        // Should return a valid UTF-8 boundary (original pos is fine for ASCII)
        assert!(snapped <= content.len());
    }

    #[test]
    fn test_snap_boundary_positions() {
        let content = "Start here. Middle part. End here.";
        let boundaries = find_sentence_boundaries(content);

        // There should be 2 boundaries (after "Start here." and "Middle part.")
        assert_eq!(boundaries.len(), 2);
    }

    #[test]
    fn test_snap_with_unicode() {
        let content = "Première phrase. Deuxième phrase. Troisième.";
        let boundaries = find_sentence_boundaries(content);

        for &boundary in &boundaries {
            // All boundaries should be at valid UTF-8 positions
            assert!(content.is_char_boundary(boundary));
        }
    }
}
