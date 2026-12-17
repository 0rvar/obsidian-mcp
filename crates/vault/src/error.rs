use thiserror::Error;

/// Why a vault operation failed, phrased for the model calling the tool:
/// each message says what to do next. No variant carries server responses,
/// URLs or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    #[error("No note exists at that path. Find the right path with list or search.")]
    NotFound,

    #[error("A note already exists at that path. Read it and edit or append to it, or choose another path.")]
    AlreadyExists,

    #[error("A deleted note still occupies that path in the vault's sync history, so a new note cannot be created there. Choose another path, or ask the user to restore or purge the deleted note in Obsidian.")]
    SoftDeleted,

    #[error("The note changed since it was read; its current version is {current_version}. Read it again and redo the change against the new text with that version.")]
    VersionMismatch { current_version: String },

    #[error("The edit at index {edit_index} matched nothing. old_string must match the note's text exactly, including whitespace and line endings; read the note again and copy the text.")]
    NoMatch { edit_index: usize },

    #[error("The edit at index {edit_index} matches {count} places (lines {}). Include more surrounding text in old_string to make it unique, or set replace_all to change every one.", join_lines(.lines))]
    AmbiguousMatch {
        edit_index: usize,
        count: usize,
        lines: Vec<usize>,
    },

    #[error("No heading in the note has exactly that text. Its headings are: {}. Use one of them exactly, without the leading #, or leave the heading out to append at the end.", join_headings(.available))]
    HeadingNotFound { available: Vec<String> },

    #[error("Invalid path: {0}")]
    InvalidPath(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error(
        "The note would exceed the 256 KiB size limit. Put the content in a separate note instead."
    )]
    TooLarge,

    #[error("The vault is still loading. Try again in a few seconds.")]
    NotReady,

    #[error(
        "The vault rejected the saved credentials or passphrase. Ask the user to sign in again."
    )]
    CredentialsRejected,

    #[error("The vault's database could not be reached. Try again shortly, and tell the user if it keeps failing.")]
    Unavailable,
}

fn join_lines(lines: &[usize]) -> String {
    lines
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn join_headings(headings: &[String]) -> String {
    if headings.is_empty() {
        return "none".into();
    }
    headings
        .iter()
        .map(|h| format!("{h:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub type Result<T> = std::result::Result<T, VaultError>;
