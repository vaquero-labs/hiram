# Orca Worker v1 wire contract

Use [these requests](request.schema.json) with `serve` (Unix socket) or `serve --stdio` (private child). The [HTTP gateway](../../gateway/) adapts the same envelopes to HTTP. No Rust memory layout or shared library ABI is required.

## Exchange

A frame starts with a four-byte unsigned big-endian count followed by that many bytes of UTF-8 JSON (1–65,536). Append the declared raw bytes only on `put` requests and successful `get` replies. Do not include them in the count. Use a single exchange per socket, half-close after writing and require EOF after the reply. On pipes, finish reading each reply before sending another request. Reconnect after a malformed or incomplete frame.

Send `v` = 1, a correlation `id`, the expected journal `authority`, `op` and object `body`. Only `capabilities` permits a null authority. Validate the peer independently. Every valid request gets the same version and ID back with either `ok: true` and `body` or `ok: false` and `error`. An error contains `code` and boolean `retryable`. Back off for `busy`, `storage_pressure` and `unavailable`. Reconcile an uncertain write by key.

| Operation | Request body | Success body |
| --- | --- | --- |
| `capabilities` | Empty object | `protocol`, `authority`, `ready`, `blocked`, `pins`, `jobKinds`, `ioBackend`, `platform`, `limits` and `approvedProjects`. Pins can be null on startup or remain visible after a fault. Require readiness, expected pins and project approval before new work. |
| `put` | `kind`, `sha256` and `bytes` for a project (≤4 MiB) or manifest (≤64 KiB) | Same descriptor after digest verification. Upload both before submitting. |
| `submit` | `key`, `manifestSha256` and optional flattened [labels](labels.json) | Job snapshot. Replaying the same key and digest returns the original job and labels. Changing the digest yields `key_conflict`. |
| `lookup` | `key` | Job snapshot or `unknown_key`. Never silently replace an observed job that disappears. |
| `cancel` | `key` and `manifestSha256` | Job snapshot. Cancellation can arrive before admission and permanently close the key. A running job may first show `cancelling`. |
| `get` | `key`, `receiptSha256` and `role` | `role`, `sha256` and `bytes` followed by the exact payload. Fetch `receipt` first. |
| `ack` | `key` and `receiptSha256` | Updated snapshot. First ACK changes `retained` to `acknowledged`. Repeats preserve `acknowledged` or `expired`. |

Identifiers match `[A-Za-z0-9_-]{1,96}`. Supply up to 16 distinct tag identifiers and 16 metadata entries. Metadata keys are case-sensitive identifiers. Each value is 1–256 UTF-8 bytes without control characters. Labels are visible to other clients of this journal. Keep sensitive identifiers private.

## Compatibility vectors

1. Hash [manifest.json](manifest.json) **as stored**, including the final newline. The lowercase SHA-256 must match [submit.json](submit.json), [queued.json](queued.json) and [succeeded.json](succeeded.json). The manifest selects `slice.v1`, plate 1, a project descriptor, three deployment digests and an opaque plan digest. These examples use illustrative pins and project data.
2. Check authority, key, job ID and manifest digest on every snapshot. The revision increases on changes. Execution counts claims, including retries after a restart. A queued job may have a prior execution. Only terminal jobs have `code`, `receiptSha256` and `availability`.
3. Hash [receipt.json](receipt.json) and compare with the successful snapshot. Check identity, execution, outcome and pins. A pre-admission cancellation has execution zero and null pins. Cancelled and failed jobs carry an empty artifact list. Success has code `ok` and exactly one `report` and one `sliced_package` totaling at most 32 MiB.
4. Match [report.json](report.json) against its receipt entry by length and hash. This example uses a real baseline report reformatted for reading. The binary package is omitted. Use `orca-worker prove` for a complete live pair. Check `gcodeSha256` and `effectiveSettingsSha256` against the uncompressed plate and settings. Time and weight are positive plate estimates in seconds and grams. Null warnings and resources indicate missing coverage.
5. Archive and verify both files before ACK. Outputs expire after seven days without ACK or one hour after the first ACK. Receipts survive expiry. A verified local copy can resolve a lost ACK even after output expiry.

See [headless manufacturing](../../docs/headless-manufacturing.md) for release checks beyond this contract.
