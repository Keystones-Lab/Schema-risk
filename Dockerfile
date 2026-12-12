# Runtime image: run SchemaRisk without installing Rust.
#
#   docker build -t schema-risk .
#   docker run --rm -v "$PWD:/work" schema-risk analyze migrations/
#
# On Windows PowerShell use:  -v "${PWD}:/work"

FROM rust:1-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang libclang-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p schema-risk

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/schema-risk /usr/local/bin/schema-risk
WORKDIR /work
ENTRYPOINT ["schema-risk"]
CMD ["--help"]
