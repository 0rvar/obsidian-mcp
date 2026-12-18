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

    /// Whether the store refused this one request for the credentials it
    /// accepted (CouchDB's 403: no access to the database, or a write that
    /// a validation function rejected).
    fn is_forbidden(_error: &Self::Error) -> bool {
        false
    }

    /// Whether a failed write may still have been applied: no answer came
    /// (a timeout, a dropped connection) or a gateway answered for the
    /// store. `false` only when the store itself refused the write or the
    /// request never left. Unknown errors count as possibly applied.
    fn may_have_landed(_error: &Self::Error) -> bool {
        true
    }

    /// Fetch unified remote settings (sync params + tweak values from milestone).
    async fn get_remote_settings(&self) -> Result<RemoteSettings, Self::Error>;

    /// List all note documents.
    /// Returns raw JSON values that will be parsed as LiveSyncNote by the client.
    /// Backend decides how to filter efficiently (e.g., CouchDB uses a view).
    async fn list_note_documents(&self) -> Result<Vec<serde_json::Value>, Self::Error>;

    /// Fetch a single document by ID.
    async fn get_document(&self, doc_id: &str) -> Result<serde_json::Value, Self::Error>;

    /// [`Self::get_document`] with the IDs of the document's other live
    /// leaf revisions in `_conflicts` (CouchDB's `?conflicts=true`); the
    /// key is absent when there are none.
    async fn get_document_with_conflicts(
        &self,
        doc_id: &str,
    ) -> Result<serde_json::Value, Self::Error>;

    /// Fetch the current (winning) revision of several documents by ID.
    /// Returns a map of doc_id -> document JSON; a document that does not
    /// exist or whose winning revision is a deletion is left out. Any other
    /// per-document failure fails the whole call, so absence is never
    /// guessed from an error.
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

    /// Create or update a document and return its new revision, when the
    /// backend reports one.
    async fn put_document_rev(
        &self,
        doc_id: &str,
        rev: Option<&str>,
        doc: serde_json::Value,
    ) -> Result<Option<String>, Self::Error> {
        self.put_document(doc_id, rev, doc).await.map(|()| None)
    }

    /// IDs of the documents whose ID lies between `start` and `end`
    /// (inclusive; `None` is unbounded), in code point order, at most
    /// `limit` of them. Deleted documents are not listed.
    async fn list_document_ids(
        &self,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, Self::Error>;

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
