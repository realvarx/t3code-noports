import { assert, describe, it } from "@effect/vitest";
import * as Effect from "effect/Effect";

import { buildNptArgs } from "./clientTunnel.ts";
import { buildSshnpdArgs } from "./daemon.ts";
import { parseAtKeysMetadata } from "./identity.ts";
import { buildSrvdArgs } from "./relay.ts";
import {
  validateApkamNamespaces,
  validateAtSign,
  validateDeviceName,
  validateDurationExpr,
  validateFilePath,
  validateRelaySpec,
  validateRootDomain,
} from "./validation.ts";

describe("noports validation & argument safety", () => {
  it.effect("normalizes valid atSigns and rejects injection payloads", () =>
    Effect.gen(function* () {
      assert.equal(yield* validateAtSign("Bob"), "@bob");
      assert.equal(yield* validateAtSign("@alice_dev"), "@alice_dev");

      const badAtSigns = ["", "@", "@bad-dash", "@foo;rm", "--flag", "@foo bar", "@foo/bar"];
      for (const candidate of badAtSigns) {
        const res = yield* Effect.result(validateAtSign(candidate));
        assert.equal(res._tag, "Failure", `expected ${candidate} to fail`);
      }
    }),
  );

  it.effect("validates device names, relays, root domains, namespaces, and paths", () =>
    Effect.gen(function* () {
      assert.equal(yield* validateDeviceName("t3_host-1"), "t3_host-1");
      assert.equal((yield* Effect.result(validateDeviceName("-leading")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateDeviceName("a".repeat(37))))._tag, "Failure");

      assert.equal(yield* validateRelaySpec("@rv_eu,@rv_am"), "@rv_eu,@rv_am");
      assert.equal(yield* validateRelaySpec("auto"), "auto");
      assert.equal((yield* Effect.result(validateRelaySpec("--flag")))._tag, "Failure");

      assert.equal(yield* validateRootDomain("root.atsign.org"), "root.atsign.org");
      assert.equal((yield* Effect.result(validateRootDomain("bad host")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateRootDomain("-bad.com")))._tag, "Failure");

      assert.deepEqual(yield* validateApkamNamespaces(["sshnp:rw"]), ["sshnp:rw"]);
      assert.equal((yield* Effect.result(validateApkamNamespaces([])))._tag, "Failure");
      assert.equal(
        (yield* Effect.result(validateApkamNamespaces(["sshnp:rw", "sshnp:rw"])))._tag,
        "Failure",
      );
      assert.equal(
        (yield* Effect.result(validateApkamNamespaces(["sshnp:admin"])))._tag,
        "Failure",
      );

      assert.equal((yield* Effect.result(validateFilePath("-evil.atKeys")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateFilePath("a\0b")))._tag, "Failure");
    }),
  );

  it.effect("builds sshnpd args strictly locked to 127.0.0.1 and requiring managers", () =>
    Effect.gen(function* () {
      const noManagers = yield* Effect.result(
        buildSshnpdArgs({
          daemonAtSign: "@bob",
          deviceName: "t3host",
          managers: [],
          localPort: 3773,
        }),
      );
      assert.equal(noManagers._tag, "Failure");

      const { args } = yield* buildSshnpdArgs({
        daemonAtSign: "@bob",
        deviceName: "t3host",
        managers: ["@alice", "@alice"],
        localPort: 3773,
        strictPostQuantum: true,
        requireEnrollmentSignature: true,
      });

      assert.include(args, "--permit-open");
      assert.equal(args[args.indexOf("--permit-open") + 1], "127.0.0.1:3773");
      assert.equal(args[args.indexOf("-m") + 1], "@alice");
      assert.include(args, "--no-allow-legacy-encryption");
      assert.include(args, "--require-enrollment-signature");
    }),
  );

  it.effect("builds npt args bound to 127.0.0.1 IPv4 with ESCR and E2EE enabled", () =>
    Effect.gen(function* () {
      const args = yield* buildNptArgs({
        target: {
          clientAtSign: "@alice",
          daemonAtSign: "@bob",
          deviceName: "t3host",
          relayAtSign: "@rv_eu",
          remotePort: 3773,
          only443: true,
          strictPostQuantum: true,
        },
        localPort: 45123,
      });
      assert.equal(args[args.indexOf("-h") + 1], "127.0.0.1");
      assert.equal(args[args.indexOf("--local-host") + 1], "127.0.0.1");
      assert.equal(args[args.indexOf("--relay-auth-mode") + 1], "escr");
      assert.include(args, "--encrypt-rvd-traffic");
      assert.include(args, "--443");
      assert.include(args, "--no-allow-legacy-encryption");
    }),
  );

  it.effect("requires explicit allowOpenManagers for open self-hosted srvd relay", () =>
    Effect.gen(function* () {
      const denied = yield* Effect.result(
        buildSrvdArgs({
          relayAtSign: "@myrelay",
          advertiseIp: "203.0.113.10",
        }),
      );
      assert.equal(denied._tag, "Failure");

      const restricted = yield* buildSrvdArgs({
        relayAtSign: "@myrelay",
        advertiseIp: "203.0.113.10",
        managers: ["@alice"],
        port443: true,
        port443BindPort: 8443,
      });
      assert.equal(restricted[restricted.indexOf("-m") + 1], "@alice");
      assert.include(restricted, "--443");
      assert.equal(restricted[restricted.indexOf("--443-bind-port") + 1], "8443");
    }),
  );

  it.effect("validates .atKeys metadata without exposing key material", () =>
    Effect.gen(function* () {
      const valid = yield* parseAtKeysMetadata(
        JSON.stringify({
          version: 1,
          atsign: "@alice",
          keys: [],
          enrollments: [
            {
              enrollmentId: "enr-123",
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
                  ],
                },
              ],
            },
          ],
        }),
      );
      assert.equal(valid.hasPostQuantumKeys, true);
      assert.equal(valid.enrollmentId, "enr-123");

      assert.equal((yield* Effect.result(validateDurationExpr("1h,30m")))._tag, "Success");
      assert.equal((yield* Effect.result(validateDurationExpr("1h,2h")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateDurationExpr("1m,2min")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateDurationExpr("1h,0m")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateDurationExpr("1H")))._tag, "Failure");
      assert.equal((yield* Effect.result(validateDurationExpr("0m")))._tag, "Failure");

      const invalid = yield* Effect.result(parseAtKeysMetadata("{}"));
      assert.equal(invalid._tag, "Failure");
    }),
  );
});
