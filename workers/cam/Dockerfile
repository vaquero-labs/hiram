ARG HIRAM_OCCT_LINK=shared

FROM rust:1.99.1-slim-bookworm AS build-cam
ARG HIRAM_OCCT_LINK=shared
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake ninja-build g++ pkg-config libsqlite3-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN HIRAM_OCCT_LINK="${HIRAM_OCCT_LINK}" cargo build --release --frozen -p hiram-cam && \
    mkdir -p /out/bin /out/lib/occt && \
    cp /src/target/release/hiram-cam /out/bin/hiram-cam && \
    if [ "${HIRAM_OCCT_LINK}" = "shared" ]; then \
      find /src/target/release/build/hiram-cam-*/out/occt-shared -maxdepth 1 \
        \( -name 'libTK*.so' -o -name 'libTK*.so.*' \) -exec cp -P {} /out/lib/occt/ \; ; \
    fi

FROM rust:1.99.1-slim-bookworm AS build-verify
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --frozen -p hiram-cam --no-default-features && \
    mkdir -p /out/bin && \
    cp /src/target/release/hiram-cam /out/bin/hiram-cam

FROM ubuntu:24.04 AS cam
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 libssl3t64 libstdc++6 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
COPY --from=build-cam --chown=10001:10001 /out/bin/hiram-cam /opt/.hiram/bin/hiram-cam
COPY --from=build-cam --chown=10001:10001 /out/lib/occt/ /opt/.hiram/lib/occt/
RUN install -d -m 700 -o 10001 -g 10001 \
    /opt/.hiram /opt/.hiram/cam /opt/.hiram/cam/data /opt/.hiram/cam/run
ENV HIRAM_HOME=/opt/.hiram PATH="/opt/.hiram/bin:${PATH}" TZ=UTC LC_ALL=C
USER 10001:10001
ENTRYPOINT ["hiram-cam"]
CMD ["serve"]

FROM ubuntu:24.04 AS cam-verify
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt
COPY --from=build-verify --chown=10001:10001 /out/bin/hiram-cam /opt/.hiram/bin/hiram-cam
RUN install -d -m 700 -o 10001 -g 10001 \
    /opt/.hiram /opt/.hiram/cam-verify /opt/.hiram/cam-verify/data /opt/.hiram/cam-verify/run
ENV HIRAM_HOME=/opt/.hiram PATH="/opt/.hiram/bin:${PATH}" TZ=UTC LC_ALL=C
USER 10001:10001
ENTRYPOINT ["hiram-cam"]
CMD ["verify", "serve"]
