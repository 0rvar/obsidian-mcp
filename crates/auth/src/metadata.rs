//! RFC 9728 protected-resource and RFC 8414 authorization-server metadata.

use axum::{extract::State, Json};
use serde_json::{json, Value};

use crate::Auth;

pub(crate) async fn protected_resource(State(auth): State<Auth>) -> Json<Value> {
    Json(json!({
        "resource": auth.inner.resource,
        "authorization_servers": [auth.inner.issuer],
        "scopes_supported": ["notes"],
        "bearer_methods_supported": ["header"],
    }))
}

pub(crate) async fn authorization_server(State(auth): State<Auth>) -> Json<Value> {
    let iss = &auth.inner.issuer;
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
        "scopes_supported": ["notes", "offline_access"],
        "authorization_response_iss_parameter_supported": true,
    }))
}
