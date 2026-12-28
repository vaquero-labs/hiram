import assert from "node:assert/strict";
import test from "node:test";
import {
  CATALOG_OPERATIONS,
  HiramApiError,
  HiramClient,
  parseSseEvents,
  sha256Hex,
  verifyBytes,
} from "../src/index.ts";

test("catalog metadata and byte verification", () => {
  const ids = new Set(CATALOG_OPERATIONS.map((op) => op.id));
  assert.ok(ids.has("file.volume"));
  assert.ok(ids.has("file.convert"));
  assert.ok(ids.has("operations.events"));

  const raw = new TextEncoder().encode('{"volumeMm3":136445.10482466174}');
  const digest = sha256Hex(raw);
  assert.equal(verifyBytes(raw, digest, raw.byteLength), digest);

  const tampered = new Uint8Array(raw);
  tampered[0] ^= 0xff;
  assert.throws(
    () => verifyBytes(tampered, digest, raw.byteLength),
    (err: unknown) => err instanceof HiramApiError && err.code === "digest_mismatch",
  );

  const events = parseSseEvents(':keepalive\nid: 3\nevent: snapshot\ndata: {"status":"succeeded"}\n\n');
  assert.equal(events.length, 1);
  assert.equal(events[0].id, "3");
  assert.equal(events[0].event, "snapshot");
});

test("live gateway replay if configured", async (t) => {
  const url = process.env["HIRAM_TEST_API_URL"];
  if (!url) return t.skip("HIRAM_TEST_API_URL is unset");
  const client = new HiramClient(url, process.env["HIRAM_TEST_API_TOKEN"] ?? "");
  const key = process.env["HIRAM_TEST_KEY"] ?? "";
  const expectedReceipt = process.env["HIRAM_TEST_RECEIPT_SHA256"] ?? "";

  const op = await client.lookupOperation(key);
  assert.equal(op.status, "succeeded");
  assert.equal(op.receiptSha256, expectedReceipt);
  const receipt = await client.getReceipt(key, expectedReceipt);
  assert.equal(sha256Hex(receipt), expectedReceipt);
  await assert.rejects(client.getReceipt(key, "0".repeat(64)), { code: "digest_mismatch" });
  const { bytes } = await client.getArtifact(key, "metrics");
  const metrics = JSON.parse(new TextDecoder().decode(bytes)) as {
    volumeMm3: number;
    areaMm2: number;
  };
  assert.ok(metrics.volumeMm3 > 0);
  assert.ok(metrics.areaMm2 > 0);
});
