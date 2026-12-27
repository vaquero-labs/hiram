.PHONY: build offline install package check check-web prove prove-stdio perf bench examples prepare
export HIRAM_ORCA_SOURCE_ROOT ?= $(abspath ../..)
WORKER := ../../target/release/hiram-orca
JOBS ?= 100
WORKERS ?= 1

build:
	$(MAKE) -C ../.. build IMAGE="$(if $(IMAGE),$(abspath $(IMAGE)))"

offline: build
	mkdir -p ../../target/offline/release
	cp ../../target/release/hiram ../../target/offline/release/hiram

install: build
	env -u HIRAM_ORCA_SOURCE_ROOT HIRAM_HOME="$(or $(HIRAM_HOME),$(HIRAM_ORCA_SOURCE_ROOT)/.hiram)" ../../target/release/hiram orca install $(if $(IMAGE),--from-file "$(IMAGE)")

package: build
	env -u HIRAM_ORCA_SOURCE_ROOT ../../target/release/hiram orca package $(if $(OUT),"$(OUT)")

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
