default: build

build:
    cargo build --workspace

test:
    cargo test --workspace

run:
    cargo run -p obsidian-mcp

# Print a new server key for SERVER_KEY_FILE
gen-key:
    cargo run -q -p obsidian-mcp -- gen-key

# Fail on any known vulnerability in Cargo.lock
audit:
    cargo audit

deploy:
    ./deploy.sh
