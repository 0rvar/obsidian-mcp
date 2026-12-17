#!/bin/bash
# Setup script for LiveSync CouchDB integration tests
# Usage: ./setup.sh [up|down|reset]

set -e
cd "$(dirname "$0")"

COUCH_URL="http://admin:password@localhost:5989"
DB_NAME="livesync_test"

wait_for_couchdb() {
    echo "Waiting for CouchDB to be ready..."
    for i in {1..30}; do
        if curl -s "$COUCH_URL/_up" > /dev/null 2>&1; then
            echo "CouchDB is ready!"
            return 0
        fi
        echo "Attempt $i/30..."
        sleep 2
    done
    echo "CouchDB failed to start"
    return 1
}

init_couchdb() {
    echo "Initializing CouchDB..."

    # Enable CORS for all origins
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/httpd/enable_cors" -d '"true"' > /dev/null
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/cors/origins" -d '"*"' > /dev/null
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/cors/credentials" -d '"true"' > /dev/null
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/cors/methods" -d '"GET, PUT, POST, HEAD, DELETE"' > /dev/null
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/cors/headers" -d '"accept, authorization, content-type, origin, referer, x-csrf-token"' > /dev/null

    # Set max document size to 50MB (for chunking tests)
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/couchdb/max_document_size" -d '"52428800"' > /dev/null

    # Configure chttpd bind address
    curl -s -X PUT "$COUCH_URL/_node/_local/_config/chttpd/bind_address" -d '"0.0.0.0"' > /dev/null

    echo "Configuration complete"
}

create_database() {
    echo "Creating test database..."

    # Delete existing database if it exists
    curl -s -X DELETE "$COUCH_URL/$DB_NAME" > /dev/null 2>&1 || true

    # Create test database
    curl -s -X PUT "$COUCH_URL/$DB_NAME" > /dev/null

    # Create sync parameters document with PBKDF2 salt for E2EE tests
    # Salt is 32 random bytes, base64 encoded
    SALT=$(openssl rand -base64 32)
    curl -s -X PUT "$COUCH_URL/$DB_NAME/_local/obsidian_livesync_sync_parameters" \
        -H "Content-Type: application/json" \
        -d "{\"pbkdf2salt\": \"$SALT\"}" > /dev/null

    # Create milestone document with default tweak values
    # Note: obsydian is intentionally misspelled to match the actual LiveSync document ID
    # Eden is enabled to test the Eden code path (see Eden + list_notes fix)
    curl -s -X PUT "$COUCH_URL/$DB_NAME/_local/obsydian_livesync_milestone" \
        -H "Content-Type: application/json" \
        -d '{
            "tweak_values": {
                "PREFERRED": {
                    "minimumChunkSize": 20,
                    "hashAlg": "xxhash64",
                    "chunkSplitterVersion": "v1",
                    "encrypt": false,
                    "usePathObfuscation": false,
                    "useEden": true,
                    "maxChunksInEden": 10,
                    "maxTotalLengthInEden": 102400,
                    "maxAgeInEden": 300,
                    "customChunkSize": 0
                }
            },
            "locked": false,
            "accepted_nodes": []
        }' > /dev/null

    echo "Database '$DB_NAME' created with PBKDF2 salt and milestone"
}

case "${1:-up}" in
    up)
        echo "Starting CouchDB..."
        docker-compose up -d
        wait_for_couchdb
        init_couchdb
        create_database
        echo ""
        echo "CouchDB is ready for testing!"
        echo "Run tests with: cargo test -p livesync-couchdb --test sync_integration"
        ;;
    down)
        echo "Stopping CouchDB..."
        docker-compose down -v
        echo "CouchDB stopped"
        ;;
    reset)
        echo "Resetting test database..."
        create_database
        echo "Database reset complete"
        ;;
    *)
        echo "Usage: $0 [up|down|reset]"
        echo "  up    - Start CouchDB and initialize (default)"
        echo "  down  - Stop CouchDB and remove volumes"
        echo "  reset - Reset the test database (keeps CouchDB running)"
        exit 1
        ;;
esac
