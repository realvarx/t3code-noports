import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";

import {
  discoverLocalIdentities,
  enrollApkamDevice,
  generateApkamOtp,
  importAtKeysFile,
  mutateApkamEnrollment,
  parseAtKeysMetadata,
  setApkamSpp,
} from "./identity.ts";
import { NoportsBinaryManager, type NoportsBinaryBundle } from "./binary.ts";

// Authentic v1 typed AtKeys document produced by pinned `at_auth` 4.2.1 (`AtKeys.toJson()`).
const SAMPLE_SDK_V6_APPROVED_ATKEYS = JSON.stringify({
  aesPkamPublicKey: null,
  aesPkamPrivateKey: null,
  aesEncryptPublicKey: null,
  aesEncryptPrivateKey: null,
  selfEncryptionKey: null,
  apkamSymmetricKey: null,
  enrollmentId: null,
  version: 1,
  atsign: "@alice",
  keys: [],
  enrollments: [
    {
      enrollmentId: "sdk-enroll-01",
      namespaces: { sshnp: "rw", sshrvd: "rw" },
      appName: "t3code",
      deviceName: "t3mobile",
      keys: [
        {
          keyId: "auth:mldsa65:1",
          material: [
            {
              role: "privateAuthentication",
              algorithm: "mldsa65",
              createdAt: "2026-12-27T12:24:19.744083Z",
              status: "active",
              bytes: "cHJpdi1tbGRzYTY1LXRlc3Q=",
            },
            {
              role: "publicAuthentication",
              algorithm: "mldsa65",
              createdAt: "2026-12-27T12:24:19.744083Z",
              status: "active",
              bytes: "cHViLW1sZHNhNjUtdGVzdA==",
            },
          ],
        },
      ],
    },
  ],
});

const SAMPLE_SDK_V6_PENDING_ATKEYS = JSON.stringify({
  aesPkamPublicKey: null,
  aesPkamPrivateKey: null,
  aesEncryptPublicKey: null,
  aesEncryptPrivateKey: null,
  selfEncryptionKey: null,
  version: 1,
  atsign: "@alice",
  keys: [],
  enrollments: [
    {
      enrollmentId: "sdk-pending-02",
      namespaces: { sshnp: "rw", sshrvd: "rw" },
      appName: "t3code",
      deviceName: "t3mobile",
      keys: [
        {
          keyId: "auth:mldsa65:1",
          material: [
            {
              role: "privateAuthentication",
              algorithm: "mldsa65",
              createdAt: "2026-12-27T12:24:19.744083Z",
              status: "pending",
              bytes: "cHJpdi1tbGRzYTY1LXRlc3Q=",
            },
          ],
        },
      ],
    },
  ],
});

// OpenSSL-pinned self-encrypted legacy .atKeys fixture matching `at_auth` 4.2.1 `FileAtKeysIo.read`.
const SAMPLE_LEGACY_ATKEYS = JSON.stringify({
  aesPkamPublicKey: "q8hRwkkkyarNsN9X2SpzhA==",
  aesPkamPrivateKey: "v9lJ9GMj3p7rlPEbtUUex8kqRuwL6Nqj57fUcgmTDnwerKXOpTyTrRi4uSUIPIGJ",
  aesEncryptPublicKey: "q8hRwkkkyarNsN9X2SpzhA==",
  aesEncryptPrivateKey: "v9lJ9GMj3p7rlPEbtUUex8kqRuwL6Nqj57fUcgmTDnwerKXOpTyTrRi4uSUIPIGJ",
  selfEncryptionKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
});

describe("noports identity metadata and keyfile management", () => {
  it.effect(
    "accepts authentic at_auth 4.2.1 typed documents, enforces version/material/atsign rules, and distinguishes pending vs active",
    () =>
      Effect.gen(function* () {
        const typed = yield* parseAtKeysMetadata(SAMPLE_SDK_V6_APPROVED_ATKEYS, "@alice");
        expect(typed).toEqual({
          embeddedAtSign: "@alice",
          hasPostQuantumKeys: true,
          hasActiveAuthentication: true,
          hasPendingAuthentication: false,
          enrollmentId: "sdk-enroll-01",
          format: "typed",
        });

        const pendingAsActive = yield* Effect.result(
          parseAtKeysMetadata(SAMPLE_SDK_V6_PENDING_ATKEYS, "@alice"),
        );
        expect(pendingAsActive._tag).toBe("Failure");

        const pendingAllowed = yield* parseAtKeysMetadata(SAMPLE_SDK_V6_PENDING_ATKEYS, "@alice", {
          allowPending: true,
        });
        expect(pendingAllowed.hasActiveAuthentication).toBe(false);
        expect(pendingAllowed.hasPendingAuthentication).toBe(true);
        expect(pendingAllowed.hasPostQuantumKeys).toBe(false);
        expect(pendingAllowed.enrollmentId).toBe("sdk-pending-02");

        const mismatched = yield* Effect.result(
          parseAtKeysMetadata(SAMPLE_SDK_V6_APPROVED_ATKEYS, "@bob"),
        );
        expect(mismatched._tag).toBe("Failure");

        const futureVersion = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS),
              version: 99,
            }),
            "@alice",
          ),
        );
        expect(futureVersion._tag).toBe("Failure");

        const nonEmptyTopLevelKeys = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS),
              keys: [{ keyId: "legacy", material: [] }],
            }),
            "@alice",
          ),
        );
        expect(nonEmptyTopLevelKeys._tag).toBe("Failure");

        const atsignOnlyAuth = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              version: 1,
              atsign: "@alice",
              keys: [],
              atsignKeys: JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS).enrollments[0].keys,
            }),
            "@alice",
          ),
        );
        expect(atsignOnlyAuth._tag).toBe("Failure");

        const malformedSnapshot = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS),
              enrollments: [
                {
                  ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS).enrollments[0],
                  namespaces: ["sshnp:rw"],
                },
              ],
            }),
            "@alice",
          ),
        );
        expect(malformedSnapshot._tag).toBe("Failure");

        const twoLiveEnrollments = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS),
              enrollments: [
                JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS).enrollments[0],
                {
                  ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS).enrollments[0],
                  enrollmentId: "sdk-enroll-02",
                },
              ],
            }),
            "@alice",
          ),
        );
        expect(twoLiveEnrollments._tag).toBe("Failure");

        const activeRejectedWhenRequirePending = yield* Effect.result(
          parseAtKeysMetadata(SAMPLE_SDK_V6_APPROVED_ATKEYS, "@alice", {
            allowPending: true,
            requirePending: true,
          }),
        );
        expect(activeRejectedWhenRequirePending._tag).toBe("Failure");

        // SDK-strict material and container checks (B1): operations shape, raw non-trimmed tokens/base64, null containers.
        const baseDoc = JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS);
        const cloneDoc = () => JSON.parse(JSON.stringify(baseDoc));
        const b1Cases = [
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].operations = "sign";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].operations = [""];
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].role = "privateAuthentication ";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].status = " active";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].bytes = " cHJpdi1tbGRzYTY1LXRlc3Q= ";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.atsignKeys = null;
            return d;
          })(),
          // v6 B1 cases: non-canonical base64 padding bits, invalid top-level flat fields, lone legacy field without selfEncryptionKey.
          (() => {
            const d = cloneDoc();
            d.enrollments[0].keys[0].material[0].bytes = "cHJpdh==";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.enrollmentId = 42;
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.selfEncryptionKey = "!!!!";
            return d;
          })(),
          (() => {
            const d = cloneDoc();
            d.aesPkamPrivateKey = "q8hRwkkkyarNsN9X2SpzhA==";
            return d;
          })(),
        ];
        for (const bad of b1Cases) {
          const outcome = yield* Effect.result(parseAtKeysMetadata(JSON.stringify(bad), "@alice"));
          expect(outcome._tag).toBe("Failure");
        }

        const decimalVersion = yield* Effect.result(
          parseAtKeysMetadata(
            SAMPLE_SDK_V6_APPROVED_ATKEYS.replace('"version":1', '"version":1.0'),
            "@alice",
          ),
        );
        expect(decimalVersion._tag).toBe("Failure");

        const urlSafeBase64 = yield* Effect.result(
          parseAtKeysMetadata(
            SAMPLE_SDK_V6_APPROVED_ATKEYS.replace("cHJpdi1tbGRzYTY1LXRlc3Q=", "_w=="),
            "@alice",
          ),
        );
        expect(urlSafeBase64._tag).toBe("Failure");

        const partialBlockLegacy = yield* Effect.result(
          parseAtKeysMetadata(
            JSON.stringify({
              ...JSON.parse(SAMPLE_SDK_V6_APPROVED_ATKEYS),
              selfEncryptionKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
              aesPkamPrivateKey: "AAAAAAA=",
            }),
            "@alice",
          ),
        );
        expect(partialBlockLegacy._tag).toBe("Failure");

        const legacy = yield* parseAtKeysMetadata(SAMPLE_LEGACY_ATKEYS);
        expect(legacy.hasPostQuantumKeys).toBe(false);
        expect(legacy.hasActiveAuthentication).toBe(true);
        expect(legacy.enrollmentId).toBeUndefined();

        const legacyWhenRequirePending = yield* Effect.result(
          parseAtKeysMetadata(SAMPLE_LEGACY_ATKEYS, undefined, {
            allowPending: true,
            requirePending: true,
          }),
        );
        expect(legacyWhenRequirePending._tag).toBe("Failure");

        const invalid = yield* Effect.result(parseAtKeysMetadata('{"aesPkamPublicKey":"only"}'));
        expect(invalid._tag).toBe("Failure");
      }),
  );

  it.effect(
    "imports authentic v6 keyfile with 0o600 permissions without mutating existing parent dir mode",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-noports-keys-" });
        const keysDir = path.join(tempDir, "existing-keys");
        yield* fs.makeDirectory(keysDir, { recursive: true, mode: 0o755 });
        yield* fs.chmod(keysDir, 0o755);

        const imported = yield* importAtKeysFile({
          atSign: "Alice",
          rawJson: SAMPLE_SDK_V6_APPROVED_ATKEYS,
          keysDir,
        });

        expect(imported.atSign).toBe("@alice");
        expect(imported.hasPostQuantumKeys).toBe(true);
        expect(imported.enrollmentId).toBe("sdk-enroll-01");

        const dirStat = yield* fs.stat(keysDir);
        expect(dirStat.mode & 0o777).toBe(0o755);

        expect(imported.filePath).toBeDefined();
        const stat = yield* fs.stat(imported.filePath!);
        expect(stat.mode & 0o777).toBe(0o600);

        const discovered = yield* discoverLocalIdentities(keysDir);
        expect(discovered).toHaveLength(1);
        expect(discovered[0]?.atSign).toBe("@alice");
        expect(discovered[0]?.hasPostQuantumKeys).toBe(true);
      }).pipe(Effect.provide(Layer.merge(NodeServices.layer, NodeCrypto.layer))),
  );

  it.effect(
    "passes SPP over interactive stdin without argv leakage, parses OTP cleanly, and rejects false-positive enrollment mutations",
    () =>
      Effect.gen(function* () {
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-noports-mock-act-" });
        const argvLogPath = path.join(tempDir, "argv.log");
        const stdinLogPath = path.join(tempDir, "stdin.log");
        const scriptPath = path.join(tempDir, "at_activate");
        const pendingOutPath = path.join(tempDir, "pending_key.atKeys");
        const activeOnlyOutPath = path.join(tempDir, "active_only_key.atKeys");
        const missingOutPath = path.join(tempDir, "missing_key.atKeys");

        yield* fs.writeFileString(
          scriptPath,
          `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const cmd = args[0];
const stdin = cmd === "interactive" ? fs.readFileSync(0, "utf8") : "";
fs.writeFileSync(${JSON.stringify(argvLogPath)}, JSON.stringify(args));
fs.writeFileSync(${JSON.stringify(stdinLogPath)}, stdin);
if (cmd === "interactive") {
  process.stdout.write("SPP set: Secret123\\n");
  process.exit(0);
}
if (cmd === "otp") {
  if (args.includes("@warnonly")) {
    process.stdout.write("Warning\\n");
  } else {
    process.stdout.write("Warning: using fallback directory\\nA1B2C3\\n");
  }
  process.exit(0);
}
if (cmd === "approve") {
  const id = args[args.indexOf("-i") + 1];
  if (id === "good-id") process.stdout.write("Approved good-id\\n");
  else if (id === "progress-id") process.stdout.write("Approving progress-id\\n");
  else if (id === "prefix-id") process.stdout.write("Approved prefix-id-longer\\n");
  else if (id === "revoked-id") process.stdout.write("Approved revoked-id, but it has since been revoked\\n");
  process.exit(0);
}
if (cmd === "revoke") {
  const id = args[args.indexOf("-i") + 1];
  if (id === "good-id") process.stdout.write("Revoked good-id\\n");
  else if (id === "unrevoked-id") process.stdout.write("Un-Revoked unrevoked-id\\n");
  process.exit(0);
}
if (cmd === "enroll") {
  const out = args[args.indexOf("-k") + 1];
  if (out === ${JSON.stringify(pendingOutPath)}) {
    fs.writeFileSync(out, ${JSON.stringify(SAMPLE_SDK_V6_PENDING_ATKEYS)}, { mode: 0o600 });
  } else if (out === ${JSON.stringify(activeOnlyOutPath)}) {
    fs.writeFileSync(out, ${JSON.stringify(SAMPLE_SDK_V6_APPROVED_ATKEYS)}, { mode: 0o600 });
  }
  process.exit(75);
}
process.exit(1);
`,
        );
        yield* fs.chmod(scriptPath, 0o755);

        const bundle: NoportsBinaryBundle = {
          source: "override",
          version: "6.0.1",
          binDir: tempDir,
          atscPath: scriptPath,
          srvPath: scriptPath,
          sshnpdPath: scriptPath,
          nptPath: scriptPath,
          srvdPath: null,
          atActivatePath: scriptPath,
        };
        const mockBinaries = Layer.succeed(NoportsBinaryManager, {
          resolve: Effect.succeed({ status: "available" as const, ...bundle }),
          install: Effect.succeed(bundle),
          ensure: Effect.succeed(bundle),
        });

        yield* setApkamSpp({
          atSign: "@alice",
          spp: "Secret123",
          expiry: "24h",
        }).pipe(Effect.provide(mockBinaries));

        const recordedArgv = JSON.parse(yield* fs.readFileString(argvLogPath)) as string[];
        const recordedStdin = yield* fs.readFileString(stdinLogPath);
        expect(recordedArgv[0]).toBe("interactive");
        expect(recordedArgv.join(" ")).not.toContain("Secret123");
        expect(recordedStdin).toBe("spp --spp Secret123 -e 24h\nexit\n");

        const otpRes = yield* generateApkamOtp({ atSign: "@alice" }).pipe(
          Effect.provide(mockBinaries),
        );
        expect(otpRes.otp).toBe("A1B2C3");

        const warnOnlyOtp = yield* Effect.result(
          generateApkamOtp({ atSign: "@warnonly" }).pipe(Effect.provide(mockBinaries)),
        );
        expect(warnOnlyOtp._tag).toBe("Failure");

        yield* mutateApkamEnrollment({
          action: "approve",
          atSign: "@alice",
          enrollmentId: "good-id",
        }).pipe(Effect.provide(mockBinaries));
        yield* mutateApkamEnrollment({
          action: "revoke",
          atSign: "@alice",
          enrollmentId: "good-id",
        }).pipe(Effect.provide(mockBinaries));

        for (const bad of [
          { action: "approve" as const, id: "progress-id" },
          { action: "approve" as const, id: "prefix-id" },
          { action: "approve" as const, id: "revoked-id" },
          { action: "revoke" as const, id: "unrevoked-id" },
        ]) {
          const outcome = yield* Effect.result(
            mutateApkamEnrollment({
              action: bad.action,
              atSign: "@alice",
              enrollmentId: bad.id,
            }).pipe(Effect.provide(mockBinaries)),
          );
          expect(outcome._tag).toBe("Failure");
        }

        const missingPending = yield* Effect.result(
          enrollApkamDevice({
            atSign: "@alice",
            appName: "t3code",
            deviceName: "t3mobile",
            passcode: "A1B2C3",
            outputKeyFilePath: missingOutPath,
          }).pipe(Effect.provide(mockBinaries)),
        );
        expect(missingPending._tag).toBe("Failure");

        const activeOnlyPending = yield* Effect.result(
          enrollApkamDevice({
            atSign: "@alice",
            appName: "t3code",
            deviceName: "t3mobile",
            passcode: "A1B2C3",
            outputKeyFilePath: activeOnlyOutPath,
          }).pipe(Effect.provide(mockBinaries)),
        );
        expect(activeOnlyPending._tag).toBe("Failure");

        const validPending = yield* enrollApkamDevice({
          atSign: "@alice",
          appName: "t3code",
          deviceName: "t3mobile",
          passcode: "A1B2C3",
          outputKeyFilePath: pendingOutPath,
        }).pipe(Effect.provide(mockBinaries));
        expect(validPending.status).toBe("pending");
        expect(validPending.enrollmentId).toBe("sdk-pending-02");
      }).pipe(Effect.provide(Layer.merge(NodeServices.layer, NodeCrypto.layer))),
  );
});
