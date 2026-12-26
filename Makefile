.PHONY: build build-cam check check-cam install check-web package prove prove-stdio offline bench perf
JOBS ?= 48

build:
	cargo build --release --locked -p hiram -p hiram-orca

build-cam:
	cargo build --release --locked -p hiram -p hiram-cam

check:
	cargo test --workspace --locked
	go -C workers/orca/gateway test -count=1 ./...
	python3 -B benchmarks/report.py --check

check-cam: build-cam
	@test -n "$(HIRAM_CAM_PYTHON)" || { echo 'Set HIRAM_CAM_PYTHON to the OCP environment interpreter' >&2; exit 2; }
	"$(HIRAM_CAM_PYTHON)" -B workers/cam/test_occt.py
	python3 -B benchmarks/test_cam.py

bench: build build-cam
	python3 -B benchmarks/run.py --jobs $(JOBS) --out "$(or $(OUT),benchmarks/local.json)"

perf:
	@cat cli/performance.txt

install check-web package prove prove-stdio offline:
	$(MAKE) -C workers/orca $@
