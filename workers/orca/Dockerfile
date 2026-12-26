FROM golang:1.26-bookworm AS go-build
WORKDIR /src
COPY gateway/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /api .

FROM scratch AS api
COPY --from=go-build /api /api
USER 10001:10001
ENTRYPOINT ["/api"]

FROM rust:1.99.1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends libarchive-dev libsqlite3-dev libssl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY examples/fixtures/*.3mf examples/fixtures/
COPY examples/source/ examples/source/
COPY examples/licenses/ examples/licenses/
COPY benchmarks/results/m3-pro-examples.json benchmarks/results/
COPY src/ src/
RUN cargo build --release --locked

FROM ubuntu:24.04 AS engine
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl libsqlite3-0 libarchive13t64 libssl3t64
WORKDIR /opt
COPY --from=build /src/target/release/orca-worker /usr/local/bin/orca-worker
RUN orca-worker install --engine-only && chmod -R a+rX .orcaworker

FROM ubuntu:24.04 AS worker
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 libarchive13t64 libssl3t64 libgtk-3-0t64 libwebkit2gtk-4.1-0 \
    libgl1 libglu1-mesa libegl1 libgl1-mesa-dri libxss1 libxkbcommon0 \
    fonts-dejavu-core ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
COPY --from=engine /opt/.orcaworker/orca-2.5.3/ .orcaworker/orca-2.5.3/
COPY --from=engine /opt/.orcaworker/bin/ .orcaworker/bin/
COPY --from=build /src/target/release/orca-worker /usr/local/bin/orca-worker
RUN install -d -m 700 -o 10001 -g 10001 .orcaworker/run .orcaworker/data
ENV ORCA_WORKER_HOME=/opt/.orcaworker
USER 10001:10001
ENTRYPOINT ["orca-worker"]
CMD ["serve"]
