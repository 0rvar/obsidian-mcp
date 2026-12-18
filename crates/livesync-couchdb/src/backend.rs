use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;
use tracing::debug;

use livesync_core::{
    Change, ChangesPage, MilestoneInfo, RemoteSettings, SyncBackend, SyncParameters,
};

use crate::error::CouchDbError;
use crate::types::{ChangesResponse, ViewResponse};

const SYNC_PARAMS_DOC_ID: &str = "_local/obsidian_livesync_sync_parameters";
const MILESTONE_DOC_ID: &str = "_local/obsydian_livesync_milestone";
/// How much longer than its longpoll timeout a changes request may take.
const CHANGES_MARGIN: Duration = Duration::from_secs(30);
/// Time allowed to open a connection to CouchDB.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for any request other than a changes longpoll, from start
/// to the end of the response body. A changes request sets its own, longer
/// limit (its longpoll plus [`CHANGES_MARGIN`]), which replaces this one.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// CouchDB backend for LiveSync storage.
pub struct CouchDbBackend {
    client: Client,
    base_url: String,
    database: String,
    auth_header: String,
}

impl CouchDbBackend {
    /// GET one document, with `query` (empty or starting with `?`).
    async fn fetch_document(
        &self,
        doc_id: &str,
        query: &str,
    ) -> Result<serde_json::Value, CouchDbError> {
        let url = format!("{}/{}{query}", self.db_url(), urlencoding::encode(doc_id));

        let response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(CouchDbError::NotFound(doc_id.to_string()));
        }

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        Ok(response.json().await?)
    }

    /// Create a CouchDB backend without changing the database.
    pub async fn new(
        url: &str,
        database: &str,
        username: &str,
        password: &str,
    ) -> Result<Self, CouchDbError> {
        Self::with_timeouts(
            url,
            database,
            username,
            password,
            CONNECT_TIMEOUT,
            REQUEST_TIMEOUT,
        )
    }

    /// [`Self::new`] with other limits than [`CONNECT_TIMEOUT`] and
    /// [`REQUEST_TIMEOUT`].
    pub fn with_timeouts(
        url: &str,
        database: &str,
        username: &str,
        password: &str,
        connect: Duration,
        request: Duration,
    ) -> Result<Self, CouchDbError> {
        let auth = BASE64.encode(format!("{}:{}", username, password));
        let client = Client::builder()
            .connect_timeout(connect)
            .timeout(request)
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        let base_url = url.trim_end_matches('/').to_string();

        let instance = Self {
            client,
            base_url,
            database: database.to_string(),
            auth_header: format!("Basic {}", auth),
        };

        Ok(instance)
    }

    fn db_url(&self) -> String {
        format!("{}/{}", self.base_url, self.database)
    }

    /// Fetch sync parameters document (contains PBKDF2 salt).
    async fn fetch_sync_parameters(&self) -> Result<SyncParameters, CouchDbError> {
        let url = format!(
            "{}/{}",
            self.db_url(),
            urlencoding::encode(SYNC_PARAMS_DOC_ID)
        );

        let response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(CouchDbError::NotFound(SYNC_PARAMS_DOC_ID.to_string()));
        }

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        let doc: serde_json::Value = response.json().await?;
        let params: SyncParameters = serde_json::from_value(doc)?;
        Ok(params)
    }

    /// Fetch milestone document (contains tweak values for all devices).
    async fn fetch_milestone(&self) -> Result<MilestoneInfo, CouchDbError> {
        let url = format!(
            "{}/{}",
            self.db_url(),
            urlencoding::encode(MILESTONE_DOC_ID)
        );

        let response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(CouchDbError::NotFound(MILESTONE_DOC_ID.to_string()));
        }

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        let doc: serde_json::Value = response.json().await?;
        let milestone: MilestoneInfo = serde_json::from_value(doc)?;
        Ok(milestone)
    }
}

#[async_trait]
impl SyncBackend for CouchDbBackend {
    type Error = CouchDbError;

    fn is_not_found(error: &Self::Error) -> bool {
        matches!(
            error,
            CouchDbError::NotFound(_) | CouchDbError::Http { status: 404, .. }
        )
    }

    fn is_conflict(error: &Self::Error) -> bool {
        matches!(error, CouchDbError::Http { status: 409, .. })
    }

    fn is_unauthorized(error: &Self::Error) -> bool {
        matches!(error, CouchDbError::Http { status: 401, .. })
    }

    fn is_forbidden(error: &Self::Error) -> bool {
        matches!(error, CouchDbError::Http { status: 403, .. })
    }

    /// CouchDB answers a refused write with a 4xx status. A 5xx can come
    /// from a proxy that gave up waiting while CouchDB went on, and a
    /// transport error after the request was sent leaves the outcome open.
    fn may_have_landed(error: &Self::Error) -> bool {
        match error {
            CouchDbError::Http { status, .. } => *status >= 500,
            CouchDbError::NotFound(_) => false,
            CouchDbError::Reqwest(e) => !(e.is_connect() || e.is_builder()),
            CouchDbError::Json(_) => true,
        }
    }

    async fn get_remote_settings(&self) -> Result<RemoteSettings, Self::Error> {
        // Fetch sync parameters document
        let sync_params = self.fetch_sync_parameters().await?;

        // Fetch milestone document
        let milestone = self.fetch_milestone().await?;

        // Extract tweak values: prefer "PREFERRED" device, then fall back to first device
        let tweak_values = milestone
            .tweak_values
            .get("PREFERRED")
            .or_else(|| milestone.tweak_values.values().next())
            .cloned()
            .unwrap_or_default();

        tracing::debug!(
            hash_alg = %tweak_values.hash_alg,
            chunker = %tweak_values.chunk_splitter_version,
            use_eden = tweak_values.use_eden,
            "Loaded remote settings"
        );

        Ok(RemoteSettings {
            pbkdf2salt: sync_params.pbkdf2salt,
            protocol_version: sync_params.protocol_version,
            tweak_values,
            locked: milestone.locked,
        })
    }

    async fn list_note_documents(&self) -> Result<Vec<serde_json::Value>, Self::Error> {
        let url = format!(
            "{}/_design/livesync/_view/notes?include_docs=true",
            self.db_url()
        );
        let mut response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            let url = format!("{}/_all_docs?include_docs=true", self.db_url());
            response = self
                .client
                .get(&url)
                .header("Authorization", &self.auth_header)
                .send()
                .await?;
        }
        if !response.status().is_success() {
            return Err(CouchDbError::Http {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        let view_response: ViewResponse = response.json().await?;
        Ok(view_response
            .rows
            .into_iter()
            .filter_map(|row| row.doc)
            .filter(|doc| {
                matches!(
                    doc.get("type").and_then(|v| v.as_str()),
                    Some("newnote" | "plain")
                ) && doc.get("deleted").and_then(|v| v.as_bool()) != Some(true)
                    && doc.get("_deleted").and_then(|v| v.as_bool()) != Some(true)
            })
            .collect())
    }

    async fn get_document(&self, doc_id: &str) -> Result<serde_json::Value, Self::Error> {
        self.fetch_document(doc_id, "").await
    }

    async fn get_document_with_conflicts(
        &self,
        doc_id: &str,
    ) -> Result<serde_json::Value, Self::Error> {
        self.fetch_document(doc_id, "?conflicts=true").await
    }

    async fn bulk_get_documents(
        &self,
        doc_ids: &[String],
    ) -> Result<HashMap<String, serde_json::Value>, Self::Error> {
        if doc_ids.is_empty() {
            return Ok(HashMap::new());
        }

        // `_all_docs` with keys answers with each document's winning
        // revision. `_bulk_get` without revisions would return every leaf,
        // including the tombstones LiveSync leaves when it resolves a
        // conflict.
        let url = format!("{}/_all_docs?include_docs=true", self.db_url());
        let body = serde_json::json!({ "keys": doc_ids });

        let response = self
            .client
            .post(&url)
            .header("Authorization", &self.auth_header)
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        let all_docs: serde_json::Value = response.json().await?;
        let malformed = |what: &str| CouchDbError::Http {
            status: 502,
            body: format!("malformed _all_docs answer: {what}"),
        };
        // Every key gets a row; a missing one must not read as a document
        // that is gone.
        let rows = all_docs["rows"]
            .as_array()
            .ok_or_else(|| malformed("no rows"))?;
        let answered: std::collections::HashSet<&str> =
            rows.iter().filter_map(|row| row["key"].as_str()).collect();
        if doc_ids.iter().any(|id| !answered.contains(id.as_str())) {
            return Err(malformed("a requested key has no row"));
        }
        let mut result = HashMap::new();
        for row in rows {
            match row.get("error").and_then(|e| e.as_str()) {
                Some("not_found") => continue,
                Some(error) => {
                    return Err(CouchDbError::Http {
                        status: 500,
                        body: format!("_all_docs row error: {error}"),
                    })
                }
                None => {}
            }
            let (Some(id), Some(doc)) = (row["id"].as_str(), row.get("doc")) else {
                continue;
            };
            if doc.is_object() {
                result.insert(id.to_string(), doc.clone());
            }
        }

        debug!("Bulk fetched {} documents", result.len());
        Ok(result)
    }

    async fn put_document(
        &self,
        doc_id: &str,
        rev: Option<&str>,
        doc: serde_json::Value,
    ) -> Result<(), Self::Error> {
        self.put_document_rev(doc_id, rev, doc).await.map(drop)
    }

    async fn put_document_rev(
        &self,
        doc_id: &str,
        rev: Option<&str>,
        mut doc: serde_json::Value,
    ) -> Result<Option<String>, Self::Error> {
        if let Some(rev) = rev {
            doc["_rev"] = serde_json::json!(rev);
        }
        let url = format!("{}/{}", self.db_url(), urlencoding::encode(doc_id));

        let response = self
            .client
            .put(&url)
            .header("Authorization", &self.auth_header)
            .header("Content-Type", "application/json")
            .json(&doc)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        let body = response.text().await?;
        Ok(serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|written| written["rev"].as_str().map(str::to_owned)))
    }

    async fn list_document_ids(
        &self,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, Self::Error> {
        // _all_docs sorts IDs by raw code point, so a key range is an ID range.
        let mut url = format!("{}/_all_docs?limit={limit}", self.db_url());
        for (name, key) in [("startkey", start), ("endkey", end)] {
            if let Some(key) = key {
                let key = serde_json::to_string(key)?;
                url.push_str(&format!("&{name}={}", urlencoding::encode(&key)));
            }
        }
        let response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(CouchDbError::Http {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        let rows: ViewResponse = response.json().await?;
        Ok(rows.rows.into_iter().map(|row| row.id).collect())
    }

    async fn get_document_rev(&self, doc_id: &str) -> Result<Option<String>, Self::Error> {
        let url = format!("{}/{}", self.db_url(), urlencoding::encode(doc_id));

        let response = self
            .client
            .head(&url)
            .header("Authorization", &self.auth_header)
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !response.status().is_success() {
            return Err(CouchDbError::Http {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }

        if let Some(etag) = response.headers().get("etag") {
            let rev = etag.to_str().unwrap_or("").trim_matches('"').to_string();
            if !rev.is_empty() {
                return Ok(Some(rev));
            }
        }

        Err(CouchDbError::Http {
            status: 502,
            body: "Existing document has no revision ETag".into(),
        })
    }

    async fn delete_document(&self, doc_id: &str) -> Result<Option<String>, Self::Error> {
        // First get the current revision
        let rev = match self.get_document_rev(doc_id).await? {
            Some(rev) => rev,
            None => return Ok(None), // Document doesn't exist
        };

        let url = format!(
            "{}/{}?rev={}",
            self.db_url(),
            urlencoding::encode(doc_id),
            urlencoding::encode(&rev)
        );

        let response = self
            .client
            .delete(&url)
            .header("Authorization", &self.auth_header)
            .send()
            .await?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(CouchDbError::Http { status, body });
        }

        debug!("Deleted document {}", doc_id);
        Ok(Some(rev))
    }

    async fn changes(
        &self,
        since: &str,
        longpoll: Option<Duration>,
        limit: Option<usize>,
    ) -> Result<ChangesPage, Self::Error> {
        let mut url = format!(
            "{}/_changes?since={}",
            self.db_url(),
            urlencoding::encode(since)
        );
        // A plain request answers at once; a longpoll one may be held for
        // its whole timeout, so the client waits that long plus a margin.
        let wait = match longpoll {
            Some(timeout) => {
                url.push_str(&format!("&feed=longpoll&timeout={}", timeout.as_millis()));
                timeout + CHANGES_MARGIN
            }
            None => CHANGES_MARGIN,
        };
        if let Some(limit) = limit {
            url.push_str(&format!("&limit={limit}"));
        }
        let response = self
            .client
            .get(&url)
            .header("Authorization", &self.auth_header)
            .header("Accept", "application/json")
            .timeout(wait)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(CouchDbError::Http {
                status: response.status().as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        let feed: ChangesResponse = response.json().await?;
        Ok(ChangesPage {
            results: feed
                .results
                .into_iter()
                .map(|row| Change {
                    rev: row.changes.into_iter().next().map(|c| c.rev),
                    id: row.id,
                    deleted: row.deleted,
                })
                .collect(),
            // CouchDB 2+ sends an opaque string; 1.x sent a number.
            last_seq: match feed.last_seq {
                serde_json::Value::String(seq) => seq,
                other => other.to_string(),
            },
        })
    }
}
