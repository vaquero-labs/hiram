// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
  CATALOG_OPERATIONS,
  HiramApiError,
  HiramClient,
  SseDecoder,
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
    "fdm.verify.v2",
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

  const dec = new SseDecoder();
  const evs = dec.push(
    new Uint8Array([
      0xef, 0xbb, 0xbf,
      ...new TextEncoder().encode("id: 7\ndata: a\n\n:keepalive\n\nid: bad\0id\ndata: b\n\n"),
    ]),
  );
  assert.deepEqual(
    evs.map((e) => [e.id, e.data]),
    [["7", "a"], ["7", "b"]],
  );
  assert.throws(
    () => new SseDecoder().push(new Uint8Array([0xff, 0xfe, 0x0a])),
    (err: unknown) => err instanceof HiramApiError && err.code === "bad_utf8",
  );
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

test("incremental pre-EOF SSE streaming (chunked + raw, split UTF-8, multiline, early stop)", async () => {
  for (const chunked of [true, false]) {
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    let markClosed!: () => void;
    const peerClosed = new Promise<void>((resolve) => {
      markClosed = resolve;
    });
    let seenLastId = false;

    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      let reqBuf = "";
      const onData = (chunk: Buffer): void => {
        reqBuf += chunk.toString("utf8");
        if (!reqBuf.includes("\r\n\r\n")) return;
        socket.off("data", onData);
        if (reqBuf.toLowerCase().includes("last-event-id: 0")) {
          seenLastId = true;
        }
        const writePart = (data: Uint8Array | string): void => {
          const buf = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
          if (chunked) {
            socket.write(`${buf.byteLength.toString(16)}\r\n`);
            socket.write(buf);
            socket.write("\r\n");
          } else {
            socket.write(buf);
          }
        };
        if (chunked) {
          socket.write(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
          );
        } else {
          socket.write(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
          );
        }
        writePart(':keepalive\n\nid: 1\nevent: snapshot\ndata: {"revision":1}\n\n');
        void gate.then(() => {
          const mu = Buffer.from("\u00b5", "utf8");
          const wrench = Buffer.from("\u{1f527}", "utf8");
          writePart(":heartbeat\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 ");
          writePart(mu.subarray(0, 1));
          writePart(mu.subarray(1));
          writePart("\r\ndata:  line-2 ");
          writePart(wrench.subarray(0, 2));
          writePart(wrench.subarray(2));
          writePart("\r\n\r\n");
        });
      };
      socket.on("data", onData);
      socket.on("error", () => markClosed());
      socket.on("close", () => markClosed());
      socket.on("end", () => markClosed());
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    try {
      const client = new HiramClient(`http://127.0.0.1:${port}`, "tok");
      const received: Array<{ id: string; event: string; data: string }> = [];
      const startedAt = Date.now();
      for await (const ev of client.iterEvents("k-sse", { lastEventId: "0" })) {
        received.push(ev);
        if (received.length === 1) {
          assert.ok(Date.now() - startedAt < 2000, "event 1 waited for EOF");
          assert.deepEqual(ev, { id: "1", event: "snapshot", data: '{"revision":1}' });
          releaseGate();
        } else if (received.length === 2) {
          assert.deepEqual(ev, {
            id: "2",
            event: "progress",
            data: "line-1 \u00b5\n line-2 \u{1f527}",
          });
          // Break early BEFORE server sends EOF!
          break;
        }
      }
      assert.equal(received.length, 2);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          peerClosed,
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`server did not see early close (chunked=${chunked})`)),
              3000,
            );
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
      assert.ok(seenLastId, "missing Last-Event-ID header");
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
});

test("live gateway replay if configured", async (t) => {
  const url = process.env["HIRAM_TEST_API_URL"];
  if (!url) return t.skip("HIRAM_TEST_API_URL is unset");
  const client = new HiramClient(url, process.env["HIRAM_TEST_API_TOKEN"] ?? "");
  const key = process.env["HIRAM_TEST_KEY"] ?? "";
  const expectedReceipt = process.env["HIRAM_TEST_RECEIPT_SHA256"] ?? "";
  const path = process.env["HIRAM_TEST_STEP_PATH"];
  if (path) assert.equal((await client.fileVolumePath(key, path)).receiptSha256, expectedReceipt);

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
  let sawSnapshot = false;
  for await (const ev of client.iterEvents(key)) {
    assert.equal(ev.event, "snapshot");
    const snap = JSON.parse(ev.data) as { receiptSha256?: string };
    assert.equal(snap.receiptSha256, expectedReceipt);
    sawSnapshot = true;
    break;
  }
  assert.ok(sawSnapshot, "expected live SSE snapshot");
  const tamperUrl = process.env["HIRAM_TEST_TAMPER_URL"];
  if (tamperUrl) {
    const tclient = new HiramClient(tamperUrl, process.env["HIRAM_TEST_API_TOKEN"] ?? "");
    await assert.rejects(tclient.getReceipt("missing-header"), { code: "digest_mismatch" });
    await assert.rejects(tclient.getReceipt("wrong-expected", "0".repeat(64)), {
      code: "digest_mismatch",
    });
    await assert.rejects(tclient.getArtifact("altered-desc", "metrics"), {
      code: "digest_mismatch",
    });
  }
});
