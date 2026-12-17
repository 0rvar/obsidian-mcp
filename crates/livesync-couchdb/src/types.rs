use serde::Deserialize;

/// CouchDB view response
#[derive(Debug, Deserialize)]
pub struct ViewResponse {
    pub total_rows: i64,
    pub offset: i64,
    pub rows: Vec<ViewRow>,
}

#[derive(Debug, Deserialize)]
pub struct ViewRow {
    pub id: String,
    pub key: serde_json::Value,
    pub value: serde_json::Value,
    #[serde(default)]
    pub doc: Option<serde_json::Value>,
}

/// CouchDB `_changes` response (normal or longpoll feed)
#[derive(Debug, Deserialize)]
pub struct ChangesResponse {
    pub results: Vec<ChangesRow>,
    pub last_seq: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct ChangesRow {
    pub id: String,
    #[serde(default)]
    pub deleted: bool,
    /// The winning revision (CouchDB's default `style=main_only`).
    #[serde(default)]
    pub changes: Vec<ChangeRev>,
}

#[derive(Debug, Deserialize)]
pub struct ChangeRev {
    pub rev: String,
}
