default: build

build:
    cargo build --workspace

test:
    cargo test --workspace

run:
    cargo run -p obsidian-mcp

# Fail on any known vulnerability in Cargo.lock
audit:
    cargo audit

deploy:
    ./deploy.sh
