// oxlint-disable effecttsgo/node-builtin-import -- the fake release server is a plain node:http server the binary downloader reaches over a real socket
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeHttpClient from "@effect/platform-node/NodeHttpClient";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as NodeHttp from "node:http";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";

import * as Binary from "./binary.ts";

describe("noports binary manager redirect & checksum verification", () => {
  it.effect(
    "follows bounded redirects under NodeHttpClient.layerUndici and rejects bad digests/loops",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-noports-bin-test-" });
        const payload = new TextEncoder().encode("not-a-real-tarball");

        const server = NodeHttp.createServer((req, res) => {
          if (req.url === "/redirect") {
            res.writeHead(302, { Location: "/payload" });
            res.end();
            return;
          }
          if (req.url === "/loop") {
            res.writeHead(302, { Location: "/loop" });
            res.end();
            return;
          }
          if (req.url === "/evil") {
            res.writeHead(302, { Location: "https://untrusted.invalid/noports.tgz" });
            res.end();
            return;
          }
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(payload);
        });

        yield* Effect.acquireRelease(
          Effect.promise(
            () =>
              new Promise<void>((resolve) => {
                server.listen(0, "127.0.0.1", () => resolve());
              }),
          ),
          () =>
            Effect.promise(
              () =>
                new Promise<void>((resolve) => {
                  server.close(() => resolve());
                }),
            ),
        );

        const address = server.address();
        if (!address || typeof address === "string") {
          throw new Error("Expected TCP server address");
        }
        const origin = `http://127.0.0.1:${address.port}`;

        // 1. Redirect followed under NodeHttpClient.layerUndici, reaches SHA-256 verification and fails on mismatch.
        const badChecksumLayer = Binary.layer({
          baseDir: tempDir,
          releaseAsset: {
            url: `${origin}/redirect`,
            sha256: "0".repeat(64),
            archive: "tgz",
          },
        }).pipe(
          Layer.provide(NodeHttpClient.layerUndici),
          Layer.provide(NodeCrypto.layer),
          Layer.provide(NodeServices.layer),
        );
        const badChecksum = yield* Effect.flatMap(
          Binary.NoportsBinaryManager,
          (m) => m.install,
        ).pipe(Effect.provide(badChecksumLayer), Effect.result);
        expect(badChecksum._tag).toBe("Failure");
        if (badChecksum._tag === "Failure") {
          expect(badChecksum.failure.reason).toBe("invalid_checksum");
        }

        // 2. Redirect loop is rejected as download_failed.
        const loopLayer = Binary.layer({
          baseDir: tempDir,
          releaseAsset: {
            url: `${origin}/loop`,
            sha256: "0".repeat(64),
            archive: "tgz",
          },
        }).pipe(
          Layer.provide(NodeHttpClient.layerUndici),
          Layer.provide(NodeCrypto.layer),
          Layer.provide(NodeServices.layer),
        );
        const loopOutcome = yield* Effect.flatMap(
          Binary.NoportsBinaryManager,
          (m) => m.install,
        ).pipe(Effect.provide(loopLayer), Effect.result);
        expect(loopOutcome._tag).toBe("Failure");
        if (loopOutcome._tag === "Failure") {
          expect(loopOutcome.failure.reason).toBe("download_failed");
        }

        // 3. Redirect to unapproved external host is rejected.
        const evilLayer = Binary.layer({
          baseDir: tempDir,
          releaseAsset: {
            url: `${origin}/evil`,
            sha256: "0".repeat(64),
            archive: "tgz",
          },
        }).pipe(
          Layer.provide(NodeHttpClient.layerUndici),
          Layer.provide(NodeCrypto.layer),
          Layer.provide(NodeServices.layer),
        );
        const evilOutcome = yield* Effect.flatMap(
          Binary.NoportsBinaryManager,
          (m) => m.install,
        ).pipe(Effect.provide(evilLayer), Effect.result);
        expect(evilOutcome._tag).toBe("Failure");
        if (evilOutcome._tag === "Failure") {
          expect(evilOutcome.failure.reason).toBe("download_failed");
        }

        // 4. Redirect to unapproved external host is also rejected under FetchHttpClient (manual redirects).
        const evilFetchLayer = Binary.layer({
          baseDir: tempDir,
          releaseAsset: {
            url: `${origin}/evil`,
            sha256: "0".repeat(64),
            archive: "tgz",
          },
        }).pipe(
          Layer.provide(FetchHttpClient.layer),
          Layer.provide(NodeCrypto.layer),
          Layer.provide(NodeServices.layer),
        );
        const evilFetchOutcome = yield* Effect.flatMap(
          Binary.NoportsBinaryManager,
          (m) => m.install,
        ).pipe(Effect.provide(evilFetchLayer), Effect.result);
        expect(evilFetchOutcome._tag).toBe("Failure");
        if (evilFetchOutcome._tag === "Failure") {
          expect(evilFetchOutcome.failure.reason).toBe("download_failed");
        }
      }).pipe(Effect.provide(NodeServices.layer)),
  );
});
