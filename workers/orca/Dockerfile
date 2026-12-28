ARG FLAVOR=slim

FROM golang:1.26-bookworm AS go-build
WORKDIR /src
COPY workers/orca/gateway/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /api .

FROM scratch AS api
COPY --from=go-build /api /api
USER 10001:10001
ENTRYPOINT ["/api"]

FROM rust:1.99.1-slim-bookworm AS build
ARG FLAVOR=slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake ninja-build curl ca-certificates libsqlite3-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN if [ "$FLAVOR" = "embedded" ]; then \
      sh scripts/vendor-orca.sh && HIRAM_ORCA_EMBED_IMAGE=vendored cargo build --release --frozen -p hiram -p hiram-orca; \
    else \
      HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen -p hiram -p hiram-orca; \
    fi

FROM ubuntu:24.04 AS engine
ARG FLAVOR=slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl libsqlite3-0 libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
COPY --from=build /src/target/release/hiram-orca /opt/.hiram/bin/hiram-orca
COPY --from=build /src/target/release/hiram /opt/.hiram/bin/hiram
ENV HIRAM_HOME=/opt/.hiram
RUN chmod 700 .hiram .hiram/bin && \
    if [ "$FLAVOR" = "embedded" ]; then \
      .hiram/bin/hiram-orca install --offline; \
    else \
      install -d -m 700 .hiram/orca .hiram/orca/bin .hiram/orca/config .hiram/orca/data .hiram/orca/run .hiram/orca/packs; \
    fi

FROM ubuntu:24.04 AS worker
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 libssl3t64 libgtk-3-0t64 libwebkit2gtk-4.1-0 \
    libgl1 libglu1-mesa libegl1 libgl1-mesa-dri libxss1 libxkbcommon0 \
    fonts-dejavu-core ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
COPY --from=engine --chown=10001:10001 /opt/.hiram/ /opt/.hiram/
RUN install -d -m 700 -o 10001 -g 10001 .hiram .hiram/orca .hiram/orca/run .hiram/orca/data
ENV HIRAM_HOME=/opt/.hiram PATH="/opt/.hiram/bin:${PATH}" TZ=UTC LC_ALL=C
USER 10001:10001
ENTRYPOINT ["hiram-orca"]
CMD ["serve"]
