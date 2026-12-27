.PHONY: build build-cam setup-cam check check-cam install check-web package prove prove-stdio offline bench perf
JOBS ?= 48
BENCH_OUT = $(or $(OUT),benchmarks/local.json)
BENCH_GRAPH = $(basename $(BENCH_OUT)).svg

build:
	sh scripts/vendor-orca.sh "$(IMAGE)"
	HIRAM_ORCA_EMBED_IMAGE=vendored cargo build --release --frozen -p hiram -p hiram-orca -p hiram-cam

build-cam:
	cargo build --release --frozen -p hiram-cam

setup-cam: build-cam
	HIRAM_HOME="$(CURDIR)/.hiram" target/release/hiram-cam doctor

check:
	sh scripts/test-install.sh
	cargo test --workspace --frozen
	go -C workers/orca/gateway test -count=1 ./...

check-cam: build-cam
	cargo test --frozen -p hiram-cam

.PHONY: check-reports check-live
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
