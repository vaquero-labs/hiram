.PHONY: build check install check-web package prove prove-stdio offline
build:
	cargo build --release --locked -p hiram -p hiram-orca

check:
	cargo test --workspace --locked
	go -C workers/orca/gateway test -count=1 ./...

install check-web package prove prove-stdio offline:
	$(MAKE) -C workers/orca $@
