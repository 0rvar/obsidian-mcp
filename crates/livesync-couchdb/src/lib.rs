mod backend;
mod error;
mod types;

pub use backend::CouchDbBackend;
pub use error::CouchDbError;

// Re-export core types for convenience
pub use livesync_core::{
    content_hash, has_tag, DecryptedMeta, LiveSyncChunk, LiveSyncClient, LiveSyncCrypto,
    LiveSyncError, LiveSyncNote, NoteListing, SyncBackend, SyncParameters, WriteCondition,
};
