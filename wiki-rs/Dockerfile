# syntax=docker/dockerfile:1.7
FROM rust:1.82-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock* ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked || cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app

COPY --from=builder /build/target/release/oplot-wiki /usr/local/bin/oplot-wiki
COPY --from=builder /build/target/release/create-admin /usr/local/bin/create-admin

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/oplot-wiki"]
