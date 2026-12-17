# obsidian-mcp

A single-user MCP server over plain HTTP that reads and writes an Obsidian vault. The vault lives in CouchDB, synced by the Obsidian Self-hosted LiveSync plugin, so the server speaks LiveSync's document, chunk and encryption format rather than touching files on disk. It runs as a container on server; the unit is defined in `hosts/server/features/obsidian-mcp.nix` in the config repo (`the config repo`).

`crates/livesync-core` is the LiveSync protocol: document and chunk types, chunking, hashing, E2EE and path obfuscation, behind a `SyncBackend` trait. `crates/livesync-couchdb` implements that trait over CouchDB's HTTP API. Both started as copies in offload and later roam (see each crate's `ORIGIN.md`); this repo is their home now, and the copies in those repos are not kept in step with it. `crates/server` is the `obsidian-mcp` binary: axum on tokio with mimalloc, listening on `LISTEN_ADDR` (default `127.0.0.1:8787`), with `GET /healthz`, and it stops cleanly on SIGTERM.

`just build`, `just test`, `just run`, `just audit` (`cargo audit` on `Cargo.lock`). The Rust toolchain comes from the user profile, not the devshell; the devshell adds just, cargo-audit and docker-compose.

`cargo test --workspace` runs only offline tests. The CouchDB integration suite is opt-in: start the fixture with `crates/livesync-couchdb/test/setup.sh up` (Docker, CouchDB on localhost:5989), run `cargo test -p livesync-couchdb --features integration-tests --test sync_integration`, and stop it with `setup.sh down`.

`just deploy` runs `deploy.sh`: it builds the root `Dockerfile` on server's buildkitd through the `server-builder` buildx builder, pushes `localhost:5000/obsidian-mcp:latest` into server's registry, pulls it with podman and restarts the unit named at the top of the script. The image is a static musl binary built with `cargo auditable` (so grype can see its crates) in a `scratch` image, running as uid 65532.
