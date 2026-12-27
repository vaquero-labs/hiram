.PHONY: build build-cam setup-cam check check-cam install check-web package prove prove-stdio offline bench perf
JOBS ?= 48
CAM_PYTHON ?= python3.12
CAM_ENV := $(CURDIR)/.venv-cam/bin/python
BENCH_OUT = $(or $(OUT),benchmarks/local.json)
BENCH_GRAPH = $(basename $(BENCH_OUT)).svg

build:
	cargo build --release --locked -p hiram -p hiram-orca

build-cam:
	cargo build --release --locked -p hiram -p hiram-cam

setup-cam: build-cam
	"$(CAM_PYTHON)" -m venv .venv-cam
	"$(CAM_ENV)" -m pip install --only-binary=:all: -r workers/cam/requirements.txt
	HIRAM_CAM_PYTHON="$(CAM_ENV)" HIRAM_HOME="$(CURDIR)/.hiram" target/release/hiram-cam doctor

check:
	sh scripts/test-install.sh
	cargo test --workspace --locked
	go -C workers/orca/gateway test -count=1 ./...
	python3 -B benchmarks/report.py --check

check-cam bench: export HIRAM_CAM_PYTHON ?= $(CAM_ENV)
check-cam: build-cam
	@test -x "$(HIRAM_CAM_PYTHON)" || { echo 'Run make setup-cam or set HIRAM_CAM_PYTHON' >&2; exit 2; }
	"$(HIRAM_CAM_PYTHON)" -B workers/cam/test_occt.py
	python3 -B benchmarks/test_cam.py

ifneq ($(wildcard .hiram/orca/orca-2.5.3/orca.json),)
bench: export HIRAM_HOME ?= $(CURDIR)/.hiram
endif
bench: build build-cam
	@test -x "$(HIRAM_CAM_PYTHON)" || { echo 'Run make setup-cam or set HIRAM_CAM_PYTHON' >&2; exit 2; }
	@test ! -e "$(BENCH_GRAPH)" || { echo 'Choose a new OUT path for this run' >&2; exit 2; }
	python3 -B benchmarks/run.py --jobs $(JOBS) --out "$(BENCH_OUT)"
	python3 -B benchmarks/report.py --show "$(BENCH_OUT)" --graph "$(BENCH_GRAPH)"

perf:
	@cat cli/performance.txt

install check-web package prove prove-stdio offline:
	$(MAKE) -C workers/orca $@
