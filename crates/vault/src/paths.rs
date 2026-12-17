//! Which vault paths the tools accept.

use unicode_normalization::UnicodeNormalization;

use crate::error::{Result, VaultError};

const MAX_PATH_BYTES: usize = 4096;

fn invalid() -> VaultError {
    VaultError::InvalidPath(
        "use a vault-relative path with no leading slash, no empty, hidden (.) or internal (_) components, no backslashes, colons, control characters or non-breaking spaces".into(),
    )
}

/// Characters Obsidian's `normalizePath` turns into a plain space. A path
/// holding one would get a different document ID once the plugin
/// normalises it.
const REWRITTEN_SPACES: [char; 2] = ['\u{a0}', '\u{202f}'];

/// A canonical vault-relative path: no traversal, hidden or internal
/// components, backslashes, colons, control characters or the spaces
/// Obsidian rewrites. The rest of what `normalizePath` changes (repeated,
/// leading and trailing slashes, backslashes) is refused here too.
fn check(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.contains(['\\', ':'])
        || path.contains(REWRITTEN_SPACES)
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.') || part.starts_with('_'))
    {
        return Err(invalid());
    }
    Ok(())
}

/// `path` in Unicode Normalization Form C. Obsidian and LiveSync name
/// files in NFC, so a path typed in another form (decomposed accents, as
/// macOS and some keyboards produce) means the same note.
pub fn nfc(path: &str) -> String {
    path.nfc().collect()
}

/// A path the tools may read or write, canonical and ending in `.md`,
/// returned in NFC (see [`nfc`]).
pub fn note_path(path: &str) -> Result<String> {
    let path = nfc(path);
    check(&path)?;
    if !path.ends_with(".md") {
        return Err(VaultError::InvalidPath("note paths must end in .md".into()));
    }
    Ok(path)
}

/// Whether a stored note belongs in the mirror: the tools could not name
/// any other.
pub fn is_note_path(path: &str) -> bool {
    note_path(path).is_ok()
}

/// Whether `path` (already in NFC) is the vault guide, `AGENTS.md` at the
/// root, in any letter case: LiveSync's default IDs ignore case, so every
/// spelling names the same document.
pub fn is_guide_path(path: &str) -> bool {
    path.to_lowercase() == "agents.md"
}

/// A folder argument as a prefix to match paths against: `""` for the
/// vault root, else the folder with one trailing `/`.
pub fn folder_prefix(folder: Option<&str>) -> Result<String> {
    let folder = nfc(folder.unwrap_or(""));
    let folder = folder.as_str();
    if folder.is_empty() {
        return Ok(String::new());
    }
    let trimmed = folder.strip_suffix('/').unwrap_or(folder);
    check(trimmed)?;
    Ok(format!("{trimmed}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_reject_internal_documents_and_noncanonical_spellings() {
        for path in [
            "",
            "/Work/a.md",
            "../a.md",
            "Work/../a.md",
            "Work//a.md",
            "Work/",
            "Work\\a.md",
            "_design/a.md",
            ".obsidian/a.md",
            "h:chunk.md",
            "Work/\na.md",
            "Work/a.txt",
        ] {
            assert!(note_path(path).is_err(), "{path:?}");
        }
        assert!(note_path("Work/My project/Åäö.md").is_ok());
    }

    #[test]
    fn paths_reject_spaces_obsidian_rewrites() {
        // Obsidian's normalizePath turns U+00A0 and U+202F into spaces, so
        // the plugin would derive another document ID for such a path.
        assert!(note_path("Work/a\u{a0}b.md").is_err());
        assert!(note_path("Work/a\u{202f}b.md").is_err());
        assert!(folder_prefix(Some("W\u{a0}ork")).is_err());
        assert!(note_path("Work/a b.md").is_ok());
    }

    #[test]
    fn paths_are_compared_in_nfc() {
        assert_eq!(note_path("Cafe\u{301}.md").unwrap(), "Caf\u{e9}.md");
        assert_eq!(folder_prefix(Some("Cafe\u{301}")).unwrap(), "Caf\u{e9}/");
        assert!(
            is_guide_path("AGENTS.md") && is_guide_path("agents.md") && is_guide_path("Agents.MD")
        );
        assert!(!is_guide_path("Work/AGENTS.md"));
    }

    #[test]
    fn folders_take_an_optional_trailing_slash() {
        assert_eq!(folder_prefix(None).unwrap(), "");
        assert_eq!(folder_prefix(Some("Work")).unwrap(), "Work/");
        assert_eq!(folder_prefix(Some("Work/")).unwrap(), "Work/");
        for bad in ["/", "Work//", "/Work/", "../x"] {
            assert!(folder_prefix(Some(bad)).is_err(), "{bad:?}");
        }
    }
}
