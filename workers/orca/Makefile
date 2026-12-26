.PHONY: build offline install package check check-web prove prove-stdio perf bench examples prepare
export HIRAM_ORCA_SOURCE_ROOT ?= $(abspath ../..)
WORKER := ../../target/release/hiram-orca
JOBS ?= 100
WORKERS ?= 1

build:
	cargo build -p hiram -p hiram-orca --release --locked

offline:
	@test -n "$(IMAGE)" || { echo 'Supply IMAGE=/path/to/OrcaSlicer-2.5.3-image' >&2; exit 2; }
	HIRAM_ORCA_EMBED_IMAGE="$(IMAGE)" cargo build -p hiram -p hiram-orca --release --locked --target-dir ../../target/offline

install: build
	$(WORKER) install $(if $(IMAGE),--from-file "$(IMAGE)")

package: build
	$(WORKER) package $(if $(OUT),"$(OUT)")

perf: build
	@echo "v0.0.1-beta benchmark. See README.md for repeat runs and failures."
	@$(WORKER) perf

bench: build
	$(WORKER) bench --brief --examples --jobs $(JOBS) --workers $(WORKERS) $(if $(OUT),--out "$(OUT)")

examples: build
	$(WORKER) bench --brief --examples --jobs 2 --restarts 1 --save "$(or $(OUT),examples/results)"

prepare: build
	$(WORKER) prepare $(if $(OUT),"$(OUT)")

check:
	cargo test --workspace --locked

check-web:
	cd gateway && go test ./...
	docker compose --profile web config --quiet

prove: build
	$(WORKER) prove $(if $(OUT),"$(OUT)")

prove-stdio: build
	$(WORKER) prove --stdio $(if $(OUT),"$(OUT)")
