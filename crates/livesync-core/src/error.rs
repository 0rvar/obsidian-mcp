use thiserror::Error;

#[derive(Debug, Error)]
pub enum LiveSyncError {
    #[error("Write precondition failed: {0}")]
    PreconditionFailed(String),

    #[error("Note not found: {0}")]
    NoteNotFound(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Encoding error: {0}")]
    Encoding(String),

    #[error("Chunk {0} already exists with different content")]
    ChunkCollision(String),

    /// The text cannot be stored so that LiveSync reads it back unchanged.
    #[error("{0}")]
    Unrepresentable(String),

    #[error("Chunk {0} of a note is missing")]
    MissingChunk(String),

    #[error("The remote database was rebuilt since this client opened it")]
    DatabaseRebuilt,

    #[error("Writing is refused: {0}")]
    WritesBlocked(String),

    #[error("The document is in a format this crate does not write over: {0}")]
    UnsupportedDocument(String),

    #[error("Missing PBKDF2 salt - sync parameters not found")]
    MissingPbkdf2Salt,

    #[error("Backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, LiveSyncError>;
