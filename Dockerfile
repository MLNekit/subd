FROM rust:1-slim AS build
WORKDIR /src
# Cache dependencies separately from our sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release
COPY src ./src
# mtimes of copied sources can be older than the dummy build: force recompile
RUN find src -name "*.rs" -exec touch {} + && cargo build --release

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/subd /usr/local/bin/subd
WORKDIR /data
EXPOSE 8080
CMD ["subd", "serve", "/etc/subd/config.json"]
