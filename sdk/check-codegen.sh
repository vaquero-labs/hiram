#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
TMP1=$(mktemp -d)
TMP2=$(mktemp -d)
trap 'rm -rf "$TMP1" "$TMP2"' EXIT

echo "[1/5] Generating OpenAPI 3.1/3.2, JSON Schemas, and 4 SDKs offline (pass 1)..."
cargo run --frozen -p hiram-gateway --bin hiram-codegen -- --out "$TMP1" >/dev/null

echo "[2/5] Regenerating offline into a second clean directory (pass 2)..."
cargo run --frozen -p hiram-gateway --bin hiram-codegen -- --out "$TMP2" >/dev/null

echo "[3/5] Verifying byte-identical reproducibility between pass 1 and pass 2..."
diff -ru "$TMP1/openapi" "$TMP2/openapi"
diff -ru "$TMP1/sdk" "$TMP2/sdk"

echo "[4/5] Verifying zero drift against committed openapi/ and sdk/ trees..."
diff -ru "$TMP1/openapi" "$ROOT/openapi"
for lang in rust python go ts; do
  diff -ru -x __pycache__ "$TMP1/sdk/$lang" "$ROOT/sdk/$lang"
done

echo "[5/5] Testing all 4 generated SDKs..."
if [ -n "${HIRAM_TEST_API_URL:-}" ]; then
  cargo test --frozen -p hiram-client -- --include-ignored
else
  cargo test --frozen -p hiram-client
fi
PYTHONPATH="$ROOT/sdk/python" python3 -B -m unittest discover -s "$ROOT/sdk/python/tests"
go -C "$ROOT/sdk/go" test -count=1 ./...
node --test "$ROOT/sdk/ts/test/client.test.mts"

echo "OK: deterministic offline codegen and all 4 SDKs verified."
