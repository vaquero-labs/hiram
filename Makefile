.PHONY: build build-embedded build-slim build-slim-orca build-cam setup-cam check check-cam install check-web package prove prove-stdio offline bench perf
JOBS ?= 48
BENCH_OUT = $(or $(OUT),benchmarks/local.json)
BENCH_GRAPH = $(basename $(BENCH_OUT)).svg

# Explicit offline-embedded release bundle (stages & embeds reviewed OrcaSlicer image).
build: build-embedded

build-embedded:
	sh scripts/vendor-orca.sh "$(IMAGE)"
	HIRAM_ORCA_EMBED_IMAGE=vendored cargo build --release --frozen -p hiram -p hiram-orca -p hiram-cam

# Explicit slim builds in a disjoint staging root (never embeds cached OrcaSlicer images).
build-slim:
	HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen --target-dir target/slim -p hiram -p hiram-orca -p hiram-cam

build-slim-orca:
	HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen --target-dir target/slim -p hiram-orca

build-cam:
	HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen -p hiram-cam

setup-cam: build-cam
	HIRAM_HOME="$(CURDIR)/.hiram" target/release/hiram-cam doctor

check:
	sh scripts/test-install.sh
	python3 -B benchmarks/test_parity_g13.py
	python3 -B benchmarks/test_corpus.py
	cargo test --workspace --frozen
	go -C workers/orca/gateway test -count=1 ./...

check-cam: build-cam
	cargo test --frozen -p hiram-cam

.PHONY: check-reports check-live check-sdk-live check-parity
check-parity:
	cargo build --frozen -p hiram -p hiram-abi
	python3 -B benchmarks/parity_g13.py --hiram "$${CARGO_TARGET_DIR:-target}/debug/hiram"

check-sdk-live:
	cargo build --frozen -p hiram
	python3 -B sdk/test_live.py "$${CARGO_TARGET_DIR:-target}/debug/hiram"

check-reports:
	python3 -B benchmarks/report.py --check
check-live: build-cam
	python3 -B benchmarks/test_cam.py

ifneq ($(wildcard .hiram/orca/orca-2.5.3/orca.json),)
bench: export HIRAM_HOME ?= $(CURDIR)/.hiram
endif
bench: build build-cam
	@test ! -e "$(BENCH_GRAPH)" || { echo 'Choose a new OUT path for this run' >&2; exit 2; }
	python3 -B benchmarks/run.py --jobs $(JOBS) --out "$(BENCH_OUT)"
	python3 -B benchmarks/report.py --show "$(BENCH_OUT)" --graph "$(BENCH_GRAPH)"

perf:
	@cat cli/performance.txt

install check-web package prove prove-stdio offline:
	$(MAKE) -C workers/orca $@

.PHONY: check-verify
check-verify:
	cargo test --frozen -p hiram-cam --no-default-features
