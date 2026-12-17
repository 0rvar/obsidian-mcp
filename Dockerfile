# syntax=docker/dockerfile:1.7
FROM rust:1.99-alpine AS builder
# gcc compiles mimalloc's C sources (libmimalloc-sys); musl-dev provides the
# static libc the binary links against.
RUN apk add --no-cache musl-dev gcc ca-certificates
# cargo-auditable embeds the dependency list (crate names and versions) in the
# binary's .dep-v0 section, which grype/syft read when scanning the image.
RUN cargo install cargo-auditable --locked --version 0.7.7
WORKDIR /app

COPY . .

# The Alpine image's host target is x86_64-unknown-linux-musl, which links
# statically by default, so target/release holds a static musl binary.
# Cache mounts keep the cargo registry, git checkouts and target/ across builds
# on the same builder. Their contents never land in an image layer, so the
# binary is copied out of target/ inside this same RUN.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo auditable build --release --locked -p obsidian-mcp \
    && strip target/release/obsidian-mcp \
    && cp target/release/obsidian-mcp /obsidian-mcp

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /obsidian-mcp /app
USER 65532:65532
ENTRYPOINT ["/app"]
