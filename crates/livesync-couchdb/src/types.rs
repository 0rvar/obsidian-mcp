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
