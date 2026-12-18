use livesync_couchdb::{CouchDbBackend, SyncBackend};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

fn server(replies: Vec<(&'static str, String)>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut raw = Vec::new();
            let mut byte = [0];
            while !raw.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                raw.push(byte[0]);
            }
            let headers = String::from_utf8(raw).unwrap();
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_lowercase()
                        .strip_prefix("content-length:")
                        .map(|s| s.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut data = vec![0; length];
            stream.read_exact(&mut data).unwrap();
            requests.push(format!("{}{}", headers, String::from_utf8(data).unwrap()));
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
        requests
    });
    (url, handle)
}

#[tokio::test]
async fn construction_needs_no_server() {
    CouchDbBackend::new("http://127.0.0.1:1", "vault", "user", "password")
        .await
        .unwrap();
}

#[tokio::test]
async fn missing_view_falls_back_without_writing_and_filters_non_notes() {
    let docs = serde_json::json!({"total_rows":4,"offset":0,"rows":[
        {"id":"a","key":"a","value":{},"doc":{"type":"newnote","path":"Archive/a.md"}},
        {"id":"b","key":"b","value":{},"doc":{"type":"leaf"}},
        {"id":"c","key":"c","value":{},"doc":{"type":"plain","deleted":true}},
        {"id":"d","key":"d","value":{},"doc":{"type":"plain","_deleted":true}}
    ]});
    let (url, handle) = server(vec![
        ("404 Not Found", "{}".into()),
        ("200 OK", docs.to_string()),
    ]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    let notes = backend.list_note_documents().await.unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["path"], "Archive/a.md");
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with("GET /vault/_design/livesync/_view/notes?include_docs=true "));
    assert!(requests[1].starts_with("GET /vault/_all_docs?include_docs=true "));
}

#[tokio::test]
async fn revision_lookup_preserves_http_failures() {
    let (url, handle) = server(vec![("403 Forbidden", String::new())]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    assert!(backend
        .get_document_rev("a")
        .await
        .unwrap_err()
        .to_string()
        .contains("403"));
    handle.join().unwrap();
}

#[tokio::test]
async fn write_uses_supplied_revision_and_returns_conflict() {
    let (url, handle) = server(vec![("409 Conflict", "{}".into())]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    assert!(backend
        .put_document("a", Some("2-current"), serde_json::json!({"_rev":"1-old"}))
        .await
        .unwrap_err()
        .to_string()
        .contains("409"));
    let requests = handle.join().unwrap();
    assert!(requests[0].contains("\"_rev\":\"2-current\""));
}

#[tokio::test]
async fn changes_pass_the_sequence_back_verbatim_and_mark_deletions() {
    let page = serde_json::json!({"results":[
        {"seq":"5-g1A","id":"f:note","changes":[{"rev":"2-a"}]},
        {"seq":"6-g1B","id":"f:gone","changes":[{"rev":"3-b"}],"deleted":true}
    ],"last_seq":"6-g1B","pending":0});
    let (url, handle) = server(vec![
        ("200 OK", page.to_string()),
        ("200 OK", r#"{"results":[],"last_seq":42}"#.into()),
    ]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    let first = backend
        .changes(
            "4-g1/+=",
            Some(std::time::Duration::from_secs(60)),
            Some(100),
        )
        .await
        .unwrap();
    assert_eq!(first.last_seq, "6-g1B");
    assert_eq!(
        first.results,
        vec![
            livesync_core::Change {
                id: "f:note".into(),
                deleted: false,
                rev: Some("2-a".into()),
            },
            livesync_core::Change {
                id: "f:gone".into(),
                deleted: true,
                rev: Some("3-b".into()),
            },
        ]
    );
    let legacy = backend.changes("now", None, None).await.unwrap();
    assert_eq!(legacy.last_seq, "42");
    assert!(legacy.results.is_empty());
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with(
        "GET /vault/_changes?since=4-g1%2F%2B%3D&feed=longpoll&timeout=60000&limit=100 "
    ));
    assert!(requests[1].starts_with("GET /vault/_changes?since=now "));
}

#[tokio::test]
async fn conflicts_and_refused_credentials_are_classified() {
    use livesync_couchdb::CouchDbError;
    let http = |status| CouchDbError::Http {
        status,
        body: String::new(),
    };
    assert!(CouchDbBackend::is_conflict(&http(409)));
    assert!(!CouchDbBackend::is_conflict(&http(500)));
    // 403 is a refusal of one request (a validate_doc_update function
    // refusing a write answers it too), not of the login.
    assert!(CouchDbBackend::is_unauthorized(&http(401)));
    assert!(!CouchDbBackend::is_unauthorized(&http(403)));
    assert!(CouchDbBackend::is_forbidden(&http(403)));
    assert!(!CouchDbBackend::is_forbidden(&http(401)));
    assert!(!CouchDbBackend::is_unauthorized(&http(404)));
}

#[tokio::test]
async fn ids_are_listed_by_range_without_bodies() {
    let rows = serde_json::json!({"total_rows":9,"offset":2,"rows":[
        {"id":"f:01","key":"f:01","value":{"rev":"1-a"}},
        {"id":"f:02","key":"f:02","value":{"rev":"4-b"}}
    ]});
    let (url, handle) = server(vec![("200 OK", rows.to_string())]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    let ids = backend
        .list_document_ids(Some("f:"), Some("f:\u{fff0}"), 5)
        .await
        .unwrap();
    assert_eq!(ids, ["f:01", "f:02"]);
    let requests = handle.join().unwrap();
    assert!(
        requests[0].starts_with(
            "GET /vault/_all_docs?limit=5&startkey=%22f%3A%22&endkey=%22f%3A%EF%BF%B0%22 "
        ),
        "{}",
        requests[0]
    );
    assert!(!requests[0].contains("include_docs"));
}

#[tokio::test]
async fn a_write_returns_the_new_revision() {
    let (url, handle) = server(vec![
        (
            "201 Created",
            r#"{"ok":true,"id":"a","rev":"3-abc"}"#.into(),
        ),
        ("201 Created", String::new()),
    ]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    assert_eq!(
        backend
            .put_document_rev("a", Some("2-old"), serde_json::json!({}))
            .await
            .unwrap()
            .as_deref(),
        Some("3-abc")
    );
    assert_eq!(
        backend
            .put_document_rev("a", None, serde_json::json!({}))
            .await
            .unwrap(),
        None
    );
    handle.join().unwrap();
}

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    use std::time::{Duration, Instant};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hold = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(3));
        drop(stream);
    });
    let backend = CouchDbBackend::with_timeouts(
        &url,
        "vault",
        "user",
        "secret",
        Duration::from_secs(1),
        Duration::from_millis(300),
    )
    .unwrap();
    let started = Instant::now();
    assert!(backend.get_document("x").await.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    hold.join().unwrap();
}

#[tokio::test]
async fn bulk_fetches_take_winners_and_fail_on_row_errors() {
    let rows = serde_json::json!({"total_rows": 3, "offset": 0, "rows": [
        {"id": "f:live", "key": "f:live", "value": {"rev": "3-b"}, "doc": {"_id": "f:live", "_rev": "3-b", "type": "plain"}},
        {"id": "f:gone", "key": "f:gone", "value": {"rev": "2-c", "deleted": true}, "doc": null},
        {"key": "f:never", "error": "not_found"}
    ]});
    let (url, handle) = server(vec![
        ("200 OK", rows.to_string()),
        (
            "200 OK",
            r#"{"rows":[{"key":"f:x","error":"internal_fabric_error"}]}"#.into(),
        ),
    ]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    let ids: Vec<String> = ["f:live", "f:gone", "f:never"].map(String::from).to_vec();
    let docs = backend.bulk_get_documents(&ids).await.unwrap();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs["f:live"]["_rev"], "3-b");
    assert!(backend.bulk_get_documents(&["f:x".into()]).await.is_err());
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with("POST /vault/_all_docs?include_docs=true"));
    assert!(requests[0].contains(r#"{"keys":["f:live","f:gone","f:never"]}"#));
}

/// `_all_docs` with keys answers every key with a row; an answer without
/// rows, or without a row for a key, is malformed and must not read as
/// "every document is gone".
#[tokio::test]
async fn a_bulk_answer_missing_rows_is_an_error() {
    let (url, handle) = server(vec![
        ("200 OK", r#"{"total_rows":0}"#.into()),
        (
            "200 OK",
            r#"{"rows":[{"id":"f:a","key":"f:a","value":{"rev":"1-a"},"doc":{"_id":"f:a","_rev":"1-a"}}]}"#.into(),
        ),
    ]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    assert!(backend.bulk_get_documents(&["f:a".into()]).await.is_err());
    assert!(backend
        .bulk_get_documents(&["f:a".into(), "f:b".into()])
        .await
        .is_err());
    handle.join().unwrap();
}

#[tokio::test]
async fn conflicts_are_asked_for_by_query() {
    let doc = serde_json::json!({"_id": "f:a", "_rev": "2-b", "_conflicts": ["2-a"]});
    let (url, handle) = server(vec![("200 OK", doc.to_string())]);
    let backend = CouchDbBackend::new(&url, "vault", "user", "password")
        .await
        .unwrap();
    let got = backend.get_document_with_conflicts("f:a").await.unwrap();
    assert_eq!(got["_conflicts"][0], "2-a");
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with("GET /vault/f%3Aa?conflicts=true "));
}

/// A write CouchDB refused (4xx) did not land; a gateway's 5xx, or a
/// request that never connected, says nothing about whether it did or
/// cannot have, respectively.
#[tokio::test]
async fn whether_a_failed_write_may_have_landed() {
    use livesync_couchdb::CouchDbError;
    let http = |status| CouchDbError::Http {
        status,
        body: String::new(),
    };
    assert!(!CouchDbBackend::may_have_landed(&http(409)));
    assert!(!CouchDbBackend::may_have_landed(&http(403)));
    assert!(CouchDbBackend::may_have_landed(&http(502)));
    assert!(CouchDbBackend::may_have_landed(&http(504)));
    let backend = CouchDbBackend::new("http://127.0.0.1:1", "vault", "user", "password")
        .await
        .unwrap();
    let refused = backend
        .put_document_rev("a", None, serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(!CouchDbBackend::may_have_landed(&refused), "{refused:?}");
}
