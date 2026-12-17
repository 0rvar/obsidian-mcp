//! Eden incubation system for chunk management.
//!
//! New chunks stay embedded in their parent document (in "Eden") until
//! they "graduate" based on age, count, or size thresholds. This reduces
//! small chunk proliferation and improves handling of frequently-edited content.
//!
//! LiveSync stores Eden as a map: `Record<DocumentID, {data: string, epoch: number}>`

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Configuration for Eden incubation behavior.
#[derive(Debug, Clone)]
pub struct EdenConfig {
    /// Maximum number of chunks to keep in Eden per document.
    pub max_chunks: usize,
    /// Maximum total size of chunks in Eden (bytes).
    pub max_total_size: usize,
    /// Maximum age before a chunk graduates (milliseconds).
    pub max_age_ms: i64,
    /// Whether Eden is enabled.
    pub enabled: bool,
}

impl Default for EdenConfig {
    fn default() -> Self {
        Self {
            max_chunks: 10,
            max_total_size: 100 * 1024, // 100KB
            max_age_ms: 5 * 60 * 1000,  // 5 minutes
            enabled: true,
        }
    }
}

impl EdenConfig {
    /// Create a disabled Eden config (all chunks graduate immediately).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Default::default()
        }
    }
}

/// A chunk currently incubating in Eden.
///
/// Stored in LiveSync format: `{data: string, epoch: number}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdenChunk {
    /// Encrypted/encoded chunk data.
    pub data: String,
    /// Timestamp when chunk was created (millis since epoch).
    /// Named "epoch" to match LiveSync's format.
    pub epoch: i64,
}

impl EdenChunk {
    /// Create a new Eden chunk.
    pub fn new(data: String, epoch: i64) -> Self {
        Self { data, epoch }
    }

    /// Get the size of this chunk's data in bytes.
    pub fn data_size(&self) -> usize {
        self.data.len()
    }
}

/// Storage for Eden state within a document.
///
/// LiveSync format: `Record<DocumentID, {data: string, epoch: number}>`
/// This is a HashMap where keys are chunk IDs and values are EdenChunk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EdenStorage {
    chunks: HashMap<String, EdenChunk>,
}

impl EdenStorage {
    /// Create empty Eden storage.
    pub fn new() -> Self {
        Self {
            chunks: HashMap::new(),
        }
    }

    /// Parse Eden storage from a JSON value (as stored in documents).
    ///
    /// Handles both LiveSync format (map) and legacy format (array with graduated).
    pub fn from_json(value: &serde_json::Value) -> Self {
        if value.is_null() {
            return Self::new();
        }

        // Try LiveSync format first (map of chunk_id -> {data, epoch})
        if let Ok(chunks) = serde_json::from_value::<HashMap<String, EdenChunk>>(value.clone()) {
            return Self { chunks };
        }

        // Try legacy format with "chunks" array
        if let Some(obj) = value.as_object() {
            if let Some(chunks_arr) = obj.get("chunks").and_then(|v| v.as_array()) {
                let mut chunks = HashMap::new();
                for chunk_val in chunks_arr {
                    if let (Some(id), Some(data), epoch) = (
                        chunk_val.get("id").and_then(|v| v.as_str()),
                        chunk_val.get("data").and_then(|v| v.as_str()),
                        chunk_val
                            .get("epoch")
                            .or_else(|| chunk_val.get("created_at"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0),
                    ) {
                        chunks.insert(id.to_string(), EdenChunk::new(data.to_string(), epoch));
                    }
                }
                return Self { chunks };
            }
        }

        Self::new()
    }

    /// Convert to JSON value for storage (LiveSync format).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.chunks).unwrap_or(serde_json::Value::Object(Default::default()))
    }

    /// Get total size of all incubating chunks.
    pub fn total_size(&self) -> usize {
        self.chunks.values().map(|c| c.data_size()).sum()
    }

    /// Get number of chunks in Eden.
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// Check if Eden is empty.
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Get a chunk by ID if it exists in Eden.
    pub fn get_chunk(&self, id: &str) -> Option<&EdenChunk> {
        self.chunks.get(id)
    }

    /// Insert a chunk into Eden.
    pub fn insert(&mut self, id: String, chunk: EdenChunk) {
        self.chunks.insert(id, chunk);
    }

    /// Remove a chunk from Eden.
    pub fn remove(&mut self, id: &str) -> Option<EdenChunk> {
        self.chunks.remove(id)
    }

    /// Check if a chunk ID exists in Eden.
    pub fn contains(&self, id: &str) -> bool {
        self.chunks.contains_key(id)
    }

    /// Iterate over all chunks with their IDs.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &EdenChunk)> {
        self.chunks.iter()
    }

    /// Get all chunk IDs.
    pub fn chunk_ids(&self) -> impl Iterator<Item = &String> {
        self.chunks.keys()
    }
}

/// Manager for Eden operations.
pub struct EdenManager {
    config: EdenConfig,
}

impl EdenManager {
    /// Create a new Eden manager with the given configuration.
    pub fn new(config: EdenConfig) -> Self {
        Self { config }
    }

    /// Create a manager with default configuration.
    pub fn with_defaults() -> Self {
        Self::new(EdenConfig::default())
    }

    /// Check if Eden is enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Determine which chunks should graduate based on current Eden state.
    ///
    /// Returns a list of chunk IDs that should be promoted to independent documents.
    /// Oldest chunks graduate first when capacity is exceeded.
    pub fn find_graduating_chunks(&self, storage: &EdenStorage, now_ms: i64) -> Vec<String> {
        if !self.config.enabled {
            // If disabled, all chunks graduate immediately
            return storage.chunk_ids().cloned().collect();
        }

        let mut graduating = Vec::new();

        // Collect chunks with their IDs and sort by age (oldest first)
        let mut chunks: Vec<_> = storage.iter().collect();
        chunks.sort_by_key(|(_, chunk)| chunk.epoch);

        // First pass: graduate chunks that are too old
        for (id, chunk) in &chunks {
            let age_ms = now_ms - chunk.epoch;
            if age_ms >= self.config.max_age_ms {
                graduating.push((*id).clone());
            }
        }

        // Second pass: graduate oldest chunks if over capacity
        // Keep only chunks that aren't already graduating
        let remaining: Vec<_> = chunks
            .iter()
            .filter(|(id, _)| !graduating.contains(*id))
            .cloned()
            .collect();

        let excess_count = remaining.len().saturating_sub(self.config.max_chunks);
        let mut current_size: usize = remaining.iter().map(|(_, c)| c.data_size()).sum();

        // Graduate oldest chunks first to get under limits
        for (id, _) in remaining.iter().take(excess_count) {
            graduating.push((*id).clone());
        }

        // Graduate more if still over size limit
        for (id, chunk) in remaining.iter().skip(excess_count) {
            if current_size <= self.config.max_total_size {
                break;
            }
            if !graduating.contains(*id) {
                graduating.push((*id).clone());
                current_size -= chunk.data_size();
            }
        }

        graduating
    }

    /// Add a chunk to Eden storage.
    ///
    /// Returns true if the chunk was added, false if it should graduate immediately.
    pub fn add_chunk(
        &self,
        storage: &mut EdenStorage,
        chunk_id: String,
        chunk: EdenChunk,
        now_ms: i64,
    ) -> bool {
        if !self.config.enabled {
            return false; // Graduate immediately
        }

        // Check if adding this chunk would exceed limits
        let new_count = storage.len() + 1;
        let new_size = storage.total_size() + chunk.data_size();

        if new_count > self.config.max_chunks || new_size > self.config.max_total_size {
            // Need to graduate some existing chunks first
            let graduating = self.find_graduating_chunks(storage, now_ms);
            for id in &graduating {
                storage.remove(id);
            }
        }

        // Now add the new chunk
        storage.insert(chunk_id, chunk);
        true
    }

    /// Remove a chunk from Eden (when it has been stored independently).
    pub fn graduate_chunk(&self, storage: &mut EdenStorage, chunk_id: &str) {
        storage.remove(chunk_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_chunk(size: usize, epoch: i64) -> EdenChunk {
        EdenChunk::new("x".repeat(size), epoch)
    }

    #[test]
    fn test_eden_storage_empty() {
        let storage = EdenStorage::new();
        assert!(storage.is_empty());
        assert_eq!(storage.total_size(), 0);
    }

    #[test]
    fn test_eden_storage_from_json_livesync_format() {
        // LiveSync format: map of chunk_id -> {data, epoch}
        let json = serde_json::json!({
            "h:abc": {"data": "encrypted", "epoch": 1000}
        });

        let storage = EdenStorage::from_json(&json);
        assert_eq!(storage.len(), 1);
        assert!(storage.contains("h:abc"));
        assert_eq!(storage.get_chunk("h:abc").unwrap().epoch, 1000);
    }

    #[test]
    fn test_eden_storage_from_json_legacy_format() {
        // Legacy format with chunks array
        let json = serde_json::json!({
            "chunks": [
                {"id": "h:abc", "data": "encrypted", "created_at": 1000}
            ],
            "graduated": ["h:old"]
        });

        let storage = EdenStorage::from_json(&json);
        assert_eq!(storage.len(), 1);
        assert!(storage.contains("h:abc"));
    }

    #[test]
    fn test_eden_storage_from_null() {
        let storage = EdenStorage::from_json(&serde_json::Value::Null);
        assert!(storage.is_empty());
    }

    #[test]
    fn test_eden_manager_disabled() {
        let manager = EdenManager::new(EdenConfig::disabled());
        assert!(!manager.is_enabled());

        let mut storage = EdenStorage::new();
        storage.insert("h:1".to_string(), make_chunk(100, 0));
        storage.insert("h:2".to_string(), make_chunk(100, 0));

        let graduating = manager.find_graduating_chunks(&storage, 1000);
        assert_eq!(graduating.len(), 2); // All graduate when disabled
    }

    #[test]
    fn test_eden_manager_age_graduation() {
        let config = EdenConfig {
            max_age_ms: 1000,
            ..Default::default()
        };
        let manager = EdenManager::new(config);

        let mut storage = EdenStorage::new();
        storage.insert("h:old".to_string(), make_chunk(100, 0));
        storage.insert("h:new".to_string(), make_chunk(100, 900));

        let graduating = manager.find_graduating_chunks(&storage, 1000);
        assert!(graduating.contains(&"h:old".to_string()));
        assert!(!graduating.contains(&"h:new".to_string()));
    }

    #[test]
    fn test_eden_manager_count_graduation() {
        let config = EdenConfig {
            max_chunks: 2,
            max_age_ms: 10000,
            ..Default::default()
        };
        let manager = EdenManager::new(config);

        let mut storage = EdenStorage::new();
        storage.insert("h:1".to_string(), make_chunk(100, 100));
        storage.insert("h:2".to_string(), make_chunk(100, 200));
        storage.insert("h:3".to_string(), make_chunk(100, 300));

        let graduating = manager.find_graduating_chunks(&storage, 1000);
        // Oldest chunk should graduate to make room
        assert!(graduating.contains(&"h:1".to_string()));
        assert_eq!(graduating.len(), 1);
    }

    #[test]
    fn test_eden_manager_size_graduation() {
        let config = EdenConfig {
            max_total_size: 250,
            max_chunks: 100,
            max_age_ms: 10000,
            ..Default::default()
        };
        let manager = EdenManager::new(config);

        let mut storage = EdenStorage::new();
        storage.insert("h:1".to_string(), make_chunk(100, 100));
        storage.insert("h:2".to_string(), make_chunk(100, 200));
        storage.insert("h:3".to_string(), make_chunk(100, 300));

        let graduating = manager.find_graduating_chunks(&storage, 1000);
        // One chunk should graduate (total 300 > max 250)
        assert!(!graduating.is_empty());
    }

    #[test]
    fn test_eden_add_chunk() {
        let manager = EdenManager::with_defaults();
        let mut storage = EdenStorage::new();

        let chunk = make_chunk(1000, 100);
        let added = manager.add_chunk(&mut storage, "h:new".to_string(), chunk, 100);

        assert!(added);
        assert_eq!(storage.len(), 1);
    }

    #[test]
    fn test_eden_graduate_chunk() {
        let manager = EdenManager::with_defaults();
        let mut storage = EdenStorage::new();
        storage.insert("h:1".to_string(), make_chunk(100, 0));

        manager.graduate_chunk(&mut storage, "h:1");

        assert!(storage.is_empty());
    }

    #[test]
    fn test_eden_storage_roundtrip() {
        let mut storage = EdenStorage::new();
        storage.insert("h:test".to_string(), make_chunk(100, 12345));

        let json = storage.to_json();
        let restored = EdenStorage::from_json(&json);

        assert_eq!(restored.len(), 1);
        assert!(restored.contains("h:test"));
        assert_eq!(restored.get_chunk("h:test").unwrap().epoch, 12345);
    }

    #[test]
    fn test_eden_to_json_livesync_format() {
        let mut storage = EdenStorage::new();
        storage.insert(
            "h:test".to_string(),
            EdenChunk::new("data123".to_string(), 999),
        );

        let json = storage.to_json();

        // Should be LiveSync format: {"h:test": {"data": "data123", "epoch": 999}}
        assert!(json.is_object());
        let obj = json.as_object().unwrap();
        assert!(obj.contains_key("h:test"));
        let chunk = obj.get("h:test").unwrap();
        assert_eq!(chunk.get("data").unwrap().as_str().unwrap(), "data123");
        assert_eq!(chunk.get("epoch").unwrap().as_i64().unwrap(), 999);
    }
}
