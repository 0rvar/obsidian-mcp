use async_trait::async_trait;
use std::collections::HashMap;
use std::time::Duration;

use crate::types::{ChangesPage, RemoteSettings};

/// Backend trait for LiveSync storage operations.
///
/// Implementations provide the storage layer (CouchDB, filesystem, etc.)
/// while the core handles protocol logic (encryption, chunking, filtering).
#[async_trait]
pub trait SyncBackend: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Whether a failed fetch means the document does not exist.
    fn is_not_found(_error: &Self::Error) -> bool {
        false
    }

    /// Whether a failed write lost to a concurrent revision of the document.
    fn is_conflict(_error: &Self::Error) -> bool {
        false
    }

    /// Whether the store refused the credentials the backend was created with.
    fn is_unauthorized(_error: &Self::Error) -> bool {
        false
    }

    /// Fetch unified remote settings (sync params + tweak values from milestone).
    async fn get_remote_settings(&self) -> Result<RemoteSettings, Self::Error>;

    /// List all note documents.
    /// Returns raw JSON values that will be parsed as LiveSyncNote by the client.
    /// Backend decides how to filter efficiently (e.g., CouchDB uses a view).
    async fn list_note_documents(&self) -> Result<Vec<serde_json::Value>, Self::Error>;

    /// Fetch a single document by ID.
    async fn get_document(&self, doc_id: &str) -> Result<serde_json::Value, Self::Error>;

    /// Fetch multiple documents by ID (for chunk fetching).
    /// Returns a map of doc_id -> document JSON.
    async fn bulk_get_documents(
        &self,
        doc_ids: &[String],
    ) -> Result<HashMap<String, serde_json::Value>, Self::Error>;

    /// Create or update a document.
    async fn put_document(
        &self,
        doc_id: &str,
        rev: Option<&str>,
        doc: serde_json::Value,
    ) -> Result<(), Self::Error>;

    /// Get document revision for optimistic locking.
    /// Returns None if the document doesn't exist.
    async fn get_document_rev(&self, doc_id: &str) -> Result<Option<String>, Self::Error>;

    /// Delete a document by ID.
    /// Returns the deleted revision if successful, None if document didn't exist.
    async fn delete_document(&self, doc_id: &str) -> Result<Option<String>, Self::Error>;

    /// Documents changed after the sequence `since`, without their bodies.
    ///
    /// `since` is an opaque sequence from an earlier page's `last_seq`, `"0"`
    /// for the whole history, or `"now"` for none, which only returns the
    /// current sequence. With `longpoll`, a call that finds nothing waits up
    /// to that long for a change before returning an empty page. Each
    /// document appears at most once per page, in its latest state.
    async fn changes(
        &self,
        since: &str,
        longpoll: Option<Duration>,
        limit: Option<usize>,
    ) -> Result<ChangesPage, Self::Error>;
}
