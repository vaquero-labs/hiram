// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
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
  for (const required of [
    "file.volume",
    "file.mass",
    "file.center_of_mass",
    "file.convert",
    "cam.verify",
    "cam.verify.v2",
    "fdm.slice",
    "fdm.verify",
    "operations.events",
  ]) {
    assert.ok(ids.has(required), `missing ${required}`);
  }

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

test("negative and wave 2 vectors offline", async () => {
  const enc = new TextEncoder();
  const artifact = enc.encode('{"totalMassG":27.0}');
  const goodReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: sha256Hex(artifact), bytes: artifact.byteLength }],
    }),
  );
  const goodSha = sha256Hex(goodReceipt);
  const badDescReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: sha256Hex(artifact), bytes: 0 }],
    }),
  );
  const alteredDescReceipt = enc.encode(
    JSON.stringify({
      artifacts: [{ role: "report", sha256: "f".repeat(64), bytes: artifact.byteLength }],
    }),
  );

  const queue: Array<{ status: number; hdr?: string; body: Uint8Array }> = [
    { status: 200, body: goodReceipt },
    { status: 200, hdr: goodSha, body: goodReceipt },
    { status: 200, hdr: sha256Hex(badDescReceipt), body: badDescReceipt },
    { status: 200, hdr: sha256Hex(alteredDescReceipt), body: alteredDescReceipt },
    { status: 200, body: artifact },
    {
      status: 400,
      body: enc.encode(
        JSON.stringify({ error: { code: "bad_density", message: "nonpositive", retryable: false, status: 400 } }),
      ),
    },
    {
      status: 503,
      body: enc.encode(
        JSON.stringify({ error: { code: "profile_unavailable", message: "offline", retryable: true, status: 503 } }),
      ),
    },
    { status: 200, body: enc.encode(JSON.stringify({ key: "m1", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "c1", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "v2", status: "succeeded" })) },
    { status: 200, body: enc.encode(JSON.stringify({ key: "stl1", status: "succeeded" })) },
  ];
  let idx = 0;
  const server = http.createServer((req, res) => {
    req.on("data", () => {});
    req.on("end", () => {
      const step = queue[idx++]!;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (step.hdr) headers["X-Hiram-Receipt-Sha256"] = step.hdr;
      res.writeHead(step.status, headers);
      res.end(step.body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as AddressInfo;
  try {
    const client = new HiramClient(`http://127.0.0.1:${port}`, "tok");
    await assert.rejects(client.getReceipt("k1"), { code: "digest_mismatch" });
    await assert.rejects(client.getReceipt("k1", "0".repeat(64)), { code: "digest_mismatch" });
    await assert.rejects(client.getArtifact("k1", "report"), { code: "bad_receipt" });
    await assert.rejects(client.getArtifact("k1", "report"), { code: "digest_mismatch" });
    await assert.rejects(
      client.fileMass("m-bad", enc.encode("STEP"), { mode: "uniform", densityGPerMm3: -1.0, source: "al" }),
      (err: unknown) =>
        err instanceof HiramApiError && err.status === 400 && err.code === "bad_density" && !err.retryable,
    );
    await assert.rejects(
      client.fdmVerify("f-unavail", { gcodeBytes: enc.encode("G1 X1") }),
      (err: unknown) =>
        err instanceof HiramApiError && err.status === 503 && err.code === "profile_unavailable" && err.retryable,
    );
    const goodRho = { mode: "uniform", densityGPerMm3: 0.0027, source: "al6061" };
    assert.equal((await client.fileMass("m1", enc.encode("STEP"), goodRho)).status, "succeeded");
    assert.equal((await client.fileCenterOfMass("c1", enc.encode("STEP"), goodRho)).status, "succeeded");
    assert.equal((await client.camVerifyV2("v2", enc.encode("G1 X1"), enc.encode("{}"))).status, "succeeded");
    assert.equal((await client.fileConvert("stl1", "stl", { stepBytes: enc.encode("STEP") })).status, "succeeded");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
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
