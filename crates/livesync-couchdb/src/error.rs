use thiserror::Error;

#[derive(Debug, Error)]
pub enum CouchDbError {
    #[error("CouchDB error {status}: {body}")]
    Http { status: u16, body: String },

    #[error("Document not found: {0}")]
    NotFound(String),

    #[error("HTTP client error: {0}")]
    Reqwest(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
