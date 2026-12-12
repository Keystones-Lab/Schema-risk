# Development image: everything needed to build and test SchemaRisk on Linux.
# Used by docker-compose.yml (service "dev") and .devcontainer/.
FROM rust:1-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang libclang-dev pkg-config libssl-dev \
      postgresql-client make \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy

WORKDIR /work
CMD ["bash"]
