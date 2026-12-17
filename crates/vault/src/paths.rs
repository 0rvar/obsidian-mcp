//! Which vault paths the tools accept.

use crate::error::{Result, VaultError};

const MAX_PATH_BYTES: usize = 4096;

fn invalid() -> VaultError {
    VaultError::InvalidPath(
        "use a vault-relative path with no leading slash, no empty, hidden (.) or internal (_) components, no backslashes, colons or control characters".into(),
    )
}

/// A canonical vault-relative path: no traversal, hidden or internal
/// components, backslashes, colons or control characters.
fn check(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.') || part.starts_with('_'))
    {
        return Err(invalid());
    }
    Ok(())
}

/// A path the tools may read or write: canonical and ending in `.md`.
pub fn note_path(path: &str) -> Result<()> {
    check(path)?;
    if !path.ends_with(".md") {
        return Err(VaultError::InvalidPath("note paths must end in .md".into()));
    }
    Ok(())
}

/// Whether a stored note belongs in the mirror: the tools could not name
/// any other.
pub fn is_note_path(path: &str) -> bool {
    note_path(path).is_ok()
}

/// A folder argument as a prefix to match paths against: `""` for the
/// vault root, else the folder with one trailing `/`.
pub fn folder_prefix(folder: Option<&str>) -> Result<String> {
    let folder = folder.unwrap_or("");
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
    fn folders_take_an_optional_trailing_slash() {
        assert_eq!(folder_prefix(None).unwrap(), "");
        assert_eq!(folder_prefix(Some("Work")).unwrap(), "Work/");
        assert_eq!(folder_prefix(Some("Work/")).unwrap(), "Work/");
        for bad in ["/", "Work//", "/Work/", "../x"] {
            assert!(folder_prefix(Some(bad)).is_err(), "{bad:?}");
        }
    }
}
