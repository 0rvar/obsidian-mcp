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
